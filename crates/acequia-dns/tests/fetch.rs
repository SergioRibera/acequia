//! Blocklist downloads against a local HTTP server.

#![cfg(feature = "fetch")]
#![expect(
    clippy::unwrap_used,
    reason = "test helpers outside #[test] functions panic on setup failures"
)]

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use acequia_core::{BlocklistFormat, BlocklistRef};
use acequia_dns::{BlocklistError, Destinations, FetchConfig, FetchError, Fetcher};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

const LIST: &[u8] = b"ads.example\ntracker.example\n";

/// Serves `LIST` on `/list.txt`, 404 elsewhere, and counts requests.
struct HttpServer {
    addr: SocketAddr,
    requests: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Drop for HttpServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl HttpServer {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&requests);
        let task = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                counter.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    let mut buffer = [0u8; 1024];
                    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                        let len = stream.read(&mut buffer).await.unwrap();
                        if len == 0 {
                            return;
                        }
                        request.extend_from_slice(&buffer[..len]);
                    }
                    let request = String::from_utf8_lossy(&request);
                    let (status, body) = if request.starts_with("GET /list.txt ") {
                        ("200 OK", LIST.to_vec())
                    } else if request.starts_with("GET /big.txt ") {
                        ("200 OK", vec![b'a'; 4096])
                    } else {
                        ("404 Not Found", Vec::new())
                    };
                    let head = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    stream.write_all(head.as_bytes()).await.unwrap();
                    stream.write_all(&body).await.unwrap();
                    stream.shutdown().await.unwrap();
                });
            }
        });
        Self {
            addr,
            requests,
            task,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }
}

/// Defaults admitting any destination: the test server is on loopback.
fn local(cache_dir: impl Into<std::path::PathBuf>) -> FetchConfig {
    FetchConfig {
        destinations: Destinations::Any,
        ..FetchConfig::new(cache_dir)
    }
}

fn reference(url: String, content: &[u8]) -> BlocklistRef {
    BlocklistRef {
        url,
        blake3: *blake3::hash(content).as_bytes(),
        format: BlocklistFormat::Domains,
    }
}

#[tokio::test]
async fn downloads_verifies_and_caches() {
    let server = HttpServer::start().await;
    let cache = tempfile::tempdir().unwrap();
    let fetcher = Fetcher::new(local(cache.path())).unwrap();
    let pinned = reference(server.url("/list.txt"), LIST);

    let list = fetcher.load(&pinned).await.unwrap();
    assert_eq!(list.block_rules(), 2);
    let cached = cache.path().join(blake3::hash(LIST).to_hex().as_str());
    assert_eq!(std::fs::read(&cached).unwrap(), LIST);

    // Served from the cache: no second request, even with the host gone.
    drop(server);
    let again = fetcher.load(&pinned).await.unwrap();
    assert_eq!(again.block_rules(), 2);
}

#[tokio::test]
async fn corrupt_cache_is_downloaded_again() {
    let server = HttpServer::start().await;
    let cache = tempfile::tempdir().unwrap();
    let pinned = reference(server.url("/list.txt"), LIST);
    let path = cache.path().join(blake3::hash(LIST).to_hex().as_str());
    std::fs::write(&path, b"tampered.example\n").unwrap();

    let fetcher = Fetcher::new(local(cache.path())).unwrap();
    let list = fetcher.load(&pinned).await.unwrap();
    assert_eq!(list.block_rules(), 2);
    assert_eq!(server.requests.load(Ordering::SeqCst), 1);
    assert_eq!(std::fs::read(&path).unwrap(), LIST);
}

#[tokio::test]
async fn content_not_matching_the_pin_is_rejected() {
    let server = HttpServer::start().await;
    let cache = tempfile::tempdir().unwrap();
    let fetcher = Fetcher::new(local(cache.path())).unwrap();
    let pinned = reference(server.url("/list.txt"), b"something else\n");

    let error = fetcher.load(&pinned).await.unwrap_err();
    assert!(matches!(
        error,
        FetchError::Verify(BlocklistError::HashMismatch { .. })
    ));
    // Nothing unverified is cached.
    assert_eq!(std::fs::read_dir(cache.path()).unwrap().count(), 0);
}

#[tokio::test]
async fn limits_and_errors() {
    let server = HttpServer::start().await;
    let cache = tempfile::tempdir().unwrap();
    let config = FetchConfig {
        max_bytes: 1024,
        ..local(cache.path())
    };
    let fetcher = Fetcher::new(config).unwrap();

    let big = reference(server.url("/big.txt"), &[b'a'; 4096]);
    assert!(matches!(
        fetcher.load(&big).await.unwrap_err(),
        FetchError::TooLarge { limit: 1024, .. }
    ));

    let missing = reference(server.url("/missing.txt"), b"");
    assert!(matches!(
        fetcher.load(&missing).await.unwrap_err(),
        FetchError::Status { status: 404, .. }
    ));

    let ftp = reference("ftp://lists.example/list.txt".to_owned(), b"");
    assert!(matches!(
        fetcher.load(&ftp).await.unwrap_err(),
        FetchError::UnsupportedUrl { .. }
    ));
}

#[tokio::test]
async fn load_all_reports_failures_and_prune_keeps_pinned_lists() {
    let server = HttpServer::start().await;
    let cache = tempfile::tempdir().unwrap();
    let fetcher = Fetcher::new(local(cache.path())).unwrap();
    let good = reference(server.url("/list.txt"), LIST);
    let bad = reference(server.url("/missing.txt"), b"x");

    let loaded = fetcher.load_all([&good, &bad]).await;
    assert_eq!(loaded.lists.len(), 1);
    assert_eq!(loaded.failures.len(), 1);
    assert_eq!(loaded.failures[0].0, bad);

    std::fs::write(cache.path().join("stale"), b"old").unwrap();
    let removed = fetcher.prune(&BTreeSet::from([good])).await.unwrap();
    assert_eq!(removed, 1);
    assert_eq!(std::fs::read_dir(cache.path()).unwrap().count(), 1);

    let empty = tempfile::tempdir().unwrap();
    let missing_dir = Fetcher::new(local(empty.path().join("absent"))).unwrap();
    assert_eq!(missing_dir.prune(&BTreeSet::new()).await.unwrap(), 0);
}

#[tokio::test]
async fn errors_name_the_host_only() {
    let server = HttpServer::start().await;
    let cache = tempfile::tempdir().unwrap();
    let fetcher = Fetcher::new(local(cache.path())).unwrap();
    let secret = reference(server.url("/missing.txt?token=s3cret"), b"x");
    let error = fetcher.load(&secret).await.unwrap_err().to_string();
    assert!(!error.contains("s3cret"), "{error}");
    assert!(!error.contains("missing.txt"), "{error}");
    assert!(error.contains(&server.addr.to_string()), "{error}");
}

/// The default fetcher never connects to loopback, whether the URL names
/// the address or a name that resolves to it, and errors carry only the
/// origin of the URL.
#[tokio::test]
async fn public_destinations_refuse_internal_addresses() {
    let server = HttpServer::start().await;
    let cache = tempfile::tempdir().unwrap();
    let fetcher = Fetcher::new(FetchConfig::new(cache.path())).unwrap();

    let literal = fetcher
        .download(&server.url("/list.txt?token=secret"))
        .await
        .unwrap_err();
    assert!(matches!(literal, FetchError::RefusedDestination { .. }));
    assert!(!literal.to_string().contains("secret"));

    let named = format!(
        "http://localhost:{}/list.txt?token=secret",
        server.addr.port()
    );
    let error = fetcher.download(&named).await.unwrap_err();
    assert!(matches!(error, FetchError::Request { .. }), "{error:?}");
    let chain = format!("{error:?}");
    assert!(!chain.contains("secret"), "{chain}");
    assert_eq!(server.requests.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn nodes_refuse_non_public_destinations() {
    let server = HttpServer::start().await;
    let cache = tempfile::tempdir().unwrap();
    let fetcher = Fetcher::new(FetchConfig::new(cache.path())).unwrap();
    let literal = reference(server.url("/list.txt"), LIST);
    assert!(matches!(
        fetcher.load(&literal).await.unwrap_err(),
        FetchError::RefusedDestination { .. }
    ));
    for url in [
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/list.txt",
        "http://[fd00::1]/list.txt",
        "http://[64:ff9b::a9fe:a9fe]/list.txt",
        "http://[2002:7f00:1::1]/list.txt",
    ] {
        assert!(
            matches!(
                fetcher.download(url).await.unwrap_err(),
                FetchError::RefusedDestination { .. }
            ),
            "{url}"
        );
    }
    // A name resolving to loopback only is refused when it resolves.
    let named = format!("http://localhost:{}/list.txt", server.addr.port());
    assert!(matches!(
        fetcher.download(&named).await.unwrap_err(),
        FetchError::Request { .. }
    ));
    assert_eq!(server.requests.load(Ordering::SeqCst), 0);

    // Opting out downloads from the same server.
    let open = Fetcher::new(local(cache.path())).unwrap();
    assert!(open.load(&literal).await.is_ok());
}

#[tokio::test]
async fn downloads_to_a_file_within_the_limit() {
    let server = HttpServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("download");
    let fetcher = Fetcher::new(FetchConfig {
        max_bytes: 1024,
        ..local(dir.path())
    })
    .unwrap();
    let file = std::fs::File::create(&path).unwrap();
    let written = fetcher
        .download_to(&server.url("/list.txt"), file, &path)
        .await
        .unwrap();
    assert_eq!(written, LIST.len() as u64);
    assert_eq!(std::fs::read(&path).unwrap(), LIST);

    let file = std::fs::File::create(&path).unwrap();
    let error = fetcher
        .download_to(&server.url("/big.txt"), file, &path)
        .await
        .unwrap_err();
    assert!(matches!(error, FetchError::TooLarge { .. }), "{error:?}");

    // Loopback, for a fetcher of public addresses only.
    let guarded = Fetcher::new(FetchConfig::new(dir.path())).unwrap();
    let file = std::fs::File::create(&path).unwrap();
    let error = guarded
        .download_to(&server.url("/list.txt"), file, &path)
        .await
        .unwrap_err();
    assert!(
        matches!(error, FetchError::RefusedDestination { .. }),
        "{error:?}"
    );
}
