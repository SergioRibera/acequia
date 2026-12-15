//! Applies a [`LinkConfig`] over rtnetlink: MTU and link up, addresses
//! (IPv6 without duplicate address detection, so they are usable at once),
//! routes in the main table; and removes them again.

use std::net::IpAddr;

use futures_util::TryStreamExt;
use rtnetlink::packet_route::address::{AddressAttribute, AddressFlags, AddressMessage};
use rtnetlink::packet_route::route::RouteMessage;
use rtnetlink::{Handle, LinkUnspec, RouteMessageBuilder};
use tokio::task::JoinHandle;

use super::{LinkConfig, Route, host_prefix};

/// Why the interface could not be configured.
#[derive(Debug, thiserror::Error)]
pub enum NetconfError {
    /// The netlink socket could not be opened.
    #[error("cannot open a netlink socket")]
    Socket(#[source] std::io::Error),
    /// No interface has this name.
    #[error("no interface named {0}")]
    NoSuchLink(String),
    /// A netlink request failed.
    #[error("netlink: {op} failed")]
    Request {
        /// What was being done.
        op: &'static str,
        /// Cause.
        #[source]
        source: rtnetlink::Error,
    },
}

/// What [`LinkSetup::apply`] added, to remove it on shutdown.
#[derive(Debug)]
pub struct LinkSetup {
    handle: Handle,
    connection: JoinHandle<()>,
    index: u32,
    addresses: Vec<AddressMessage>,
    routes: Vec<RouteMessage>,
}

impl LinkSetup {
    /// Configures interface `name`. Must run inside a tokio runtime.
    ///
    /// # Errors
    ///
    /// [`NetconfError`] when netlink is unavailable, the interface does not
    /// exist or the kernel refuses a change (missing `CAP_NET_ADMIN`). What
    /// was applied before the failure is removed again.
    pub async fn apply(name: &str, config: &LinkConfig) -> Result<Self, NetconfError> {
        let (connection, handle, _) = rtnetlink::new_connection().map_err(NetconfError::Socket)?;
        let connection = tokio::spawn(connection);
        let index = match link_index(&handle, name).await {
            Ok(index) => index,
            Err(error) => {
                connection.abort();
                return Err(error);
            }
        };
        let mut setup = Self {
            handle,
            connection,
            index,
            addresses: Vec::new(),
            routes: Vec::new(),
        };
        if let Err(error) = setup.configure(config).await {
            setup.cleanup().await;
            return Err(error);
        }
        tracing::info!(
            interface = name,
            index,
            addresses = config.addresses.len(),
            routes = config.routes.len(),
            mtu = config.mtu,
            "tunnel interface configured"
        );
        Ok(setup)
    }

    /// Interface index.
    #[must_use]
    pub const fn index(&self) -> u32 {
        self.index
    }

    async fn configure(&mut self, config: &LinkConfig) -> Result<(), NetconfError> {
        let link = LinkUnspec::new_with_index(self.index)
            .mtu(config.mtu)
            .up()
            .build();
        self.handle
            .link()
            .set(link)
            .execute()
            .await
            .map_err(|source| NetconfError::Request {
                op: "set link up and MTU",
                source,
            })?;

        for &address in &config.addresses {
            let mut request = self
                .handle
                .address()
                .add(self.index, address, host_prefix(address))
                .replace();
            if address.is_ipv6() {
                request
                    .message_mut()
                    .attributes
                    .push(AddressAttribute::Flags(AddressFlags::Nodad));
            }
            let message = request.message_mut().clone();
            request
                .execute()
                .await
                .map_err(|source| NetconfError::Request {
                    op: "add address",
                    source,
                })?;
            self.addresses.push(message);
        }

        for route in &config.routes {
            let message = route_message(route, self.index);
            self.handle
                .route()
                .add(message.clone())
                .replace()
                .execute()
                .await
                .map_err(|source| NetconfError::Request {
                    op: "add route",
                    source,
                })?;
            self.routes.push(message);
        }
        Ok(())
    }

    /// Removes the routes and addresses this setup added. Missing entries
    /// (the interface is already gone) are not errors; other failures are
    /// logged, since shutdown continues regardless.
    pub async fn cleanup(mut self) {
        for route in std::mem::take(&mut self.routes) {
            if let Err(error) = self.handle.route().del(route).execute().await
                && !is_gone(&error)
            {
                tracing::warn!(%error, "cannot remove tunnel route");
            }
        }
        for address in std::mem::take(&mut self.addresses) {
            if let Err(error) = self.handle.address().del(address).execute().await
                && !is_gone(&error)
            {
                tracing::warn!(%error, "cannot remove tunnel address");
            }
        }
        self.connection.abort();
    }
}

async fn link_index(handle: &Handle, name: &str) -> Result<u32, NetconfError> {
    let mut links = handle.link().get().match_name(name.to_owned()).execute();
    match links.try_next().await {
        Ok(Some(link)) => Ok(link.header.index),
        Ok(None) => Err(NetconfError::NoSuchLink(name.to_owned())),
        Err(error) if is_gone(&error) => Err(NetconfError::NoSuchLink(name.to_owned())),
        Err(source) => Err(NetconfError::Request {
            op: "look up link",
            source,
        }),
    }
}

fn route_message(route: &Route, index: u32) -> RouteMessage {
    match route.network {
        IpAddr::V4(network) => RouteMessageBuilder::<std::net::Ipv4Addr>::new()
            .destination_prefix(network, route.prefix)
            .output_interface(index)
            .build(),
        IpAddr::V6(network) => RouteMessageBuilder::<std::net::Ipv6Addr>::new()
            .destination_prefix(network, route.prefix)
            .output_interface(index)
            .build(),
    }
}

/// The object no longer exists (removed with the interface).
fn is_gone(error: &rtnetlink::Error) -> bool {
    let rtnetlink::Error::NetlinkError(message) = error else {
        return false;
    };
    matches!(
        message.raw_code().abs(),
        libc::ENOENT | libc::ENODEV | libc::ESRCH | libc::EADDRNOTAVAIL
    )
}
