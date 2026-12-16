//! One HTTP attempt of a delivery.
//!
//! Each attempt gets a client of its own that connects only to the
//! addresses checked for it (no second resolution, no proxy), follows no
//! redirect, gives up after 10 seconds and reads at most the first KiB of
//! the answer. Certificates are always verified.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use acequia_core::control::admin::DeliveryError;
use url::Url;

/// How long an attempt may take, connection included.
pub(crate) const TIMEOUT: Duration = Duration::from_secs(10);

/// Bytes of an answer kept as its excerpt.
pub(crate) const EXCERPT_MAX: usize = 1_024;

/// What an attempt sends.
#[derive(Clone, Debug)]
pub(crate) struct Request {
    pub(crate) url: Url,
    /// Where the URL's host is reached; empty for an address literal.
    pub(crate) addrs: Vec<SocketAddr>,
    pub(crate) id: String,
    pub(crate) timestamp: i64,
    pub(crate) signatures: String,
    pub(crate) body: Vec<u8>,
}

/// What an attempt got.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Answer {
    pub(crate) status: Option<u16>,
    pub(crate) error: Option<DeliveryError>,
    pub(crate) excerpt: String,
    /// Seconds a `429` or `503` asked to wait.
    pub(crate) retry_after: Option<i64>,
    pub(crate) duration_ms: u32,
}

impl Answer {
    /// An attempt that never left: `error` and no status.
    pub(crate) const fn unsent(error: DeliveryError) -> Self {
        Self {
            status: None,
            error: Some(error),
            excerpt: String::new(),
            retry_after: None,
            duration_ms: 0,
        }
    }

    /// Whether the receiver accepted it: a `2xx`.
    pub(crate) fn accepted(&self) -> bool {
        self.error.is_none()
            && self
                .status
                .is_some_and(|status| (200..300).contains(&status))
    }
}

/// Sends `request` once.
pub(crate) async fn send(request: Request) -> Answer {
    let started = Instant::now();
    let mut answer = attempt(request).await;
    answer.duration_ms = u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
    answer
}

async fn attempt(request: Request) -> Answer {
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(TIMEOUT)
        .timeout(TIMEOUT)
        .pool_max_idle_per_host(0)
        .user_agent(concat!("acequia-coordinator/", env!("CARGO_PKG_VERSION")));
    if let Some(host) = request.url.host_str()
        && !request.addrs.is_empty()
    {
        builder = builder.resolve_to_addrs(host, &request.addrs);
    }
    let Ok(client) = builder.build() else {
        return Answer::unsent(DeliveryError::Connect);
    };
    let sent = client
        .post(request.url)
        .header("content-type", "application/json")
        .header("webhook-id", request.id)
        .header("webhook-timestamp", request.timestamp.to_string())
        .header("webhook-signature", request.signatures)
        .body(request.body)
        .send()
        .await;
    let mut response = match sent {
        Ok(response) => response,
        Err(error) => return Answer::unsent(classify(&error)),
    };
    let status = response.status().as_u16();
    let retry_after = response
        .headers()
        .get("retry-after")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<i64>().ok())
        .filter(|secs| *secs >= 0);
    let textual = response
        .headers()
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .is_none_or(|kind| {
            let kind = kind.to_ascii_lowercase();
            kind.starts_with("text/") || kind.contains("json") || kind.contains("xml")
        });
    let mut read = Vec::new();
    while read.len() < EXCERPT_MAX {
        match response.chunk().await {
            Ok(Some(chunk)) => read.extend_from_slice(&chunk),
            // A body that stalls or breaks after the status line does not
            // change the answer.
            Ok(None) | Err(_) => break,
        }
    }
    read.truncate(EXCERPT_MAX);
    Answer {
        status: Some(status),
        error: (300..400)
            .contains(&status)
            .then_some(DeliveryError::Redirect),
        excerpt: if textual {
            excerpt(&read)
        } else {
            String::new()
        },
        retry_after,
        duration_ms: 0,
    }
}

/// Text of an answer's first bytes without control characters.
fn excerpt(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_owned()
}

fn classify(error: &reqwest::Error) -> DeliveryError {
    if error.is_timeout() {
        return DeliveryError::Timeout;
    }
    let mut source: Option<&dyn std::error::Error> = Some(error);
    while let Some(at) = source {
        let text = at.to_string().to_ascii_lowercase();
        if text.contains("certificate") || text.contains("tls") || text.contains("handshake") {
            return DeliveryError::Tls;
        }
        if text.contains("timed out") {
            return DeliveryError::Timeout;
        }
        source = at.source();
    }
    DeliveryError::Connect
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn excerpts_drop_control_characters() {
        assert_eq!(excerpt(b"ok\r\n\x1b[31mred\x00"), "ok   [31mred");
    }
}
