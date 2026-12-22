//! Where a connection comes from, also behind a proxy.

use std::fmt;
use std::net::{IpAddr, SocketAddr};

use stealthos_core::cidr::{CidrSet, canonicalize};
use tokio_tungstenite::tungstenite::http::{HeaderMap, HeaderName};

/// The source of a connection.
///
/// [`ip`](Self::ip) is the client, for limits per address. What is printed is
/// the TCP neighbour: behind a proxy the log names the proxy, not the people.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RemoteAddr {
    neighbour: SocketAddr,
    client: IpAddr,
}

impl RemoteAddr {
    /// Address of the client, as far as it is known.
    #[must_use]
    pub const fn ip(&self) -> IpAddr {
        self.client
    }
}

impl From<SocketAddr> for RemoteAddr {
    fn from(neighbour: SocketAddr) -> Self {
        Self {
            neighbour,
            client: neighbour.ip(),
        }
    }
}

impl fmt::Display for RemoteAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.neighbour.fmt(f)
    }
}

impl fmt::Debug for RemoteAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.neighbour.fmt(f)
    }
}

/// A proxy in front of the relay that states the client's address in a header.
#[derive(Debug, Clone)]
pub struct TrustedProxy {
    addresses: CidrSet,
    header: HeaderName,
}

impl TrustedProxy {
    /// `addresses` are those the proxy connects from, single or as CIDR.
    ///
    /// # Errors
    ///
    /// When an address or the header name is malformed, when one is missing,
    /// or when the addresses include everybody.
    pub fn new(addresses: &[String], header: &str) -> Result<Self, String> {
        if addresses.is_empty() || header.is_empty() {
            return Err("addresses and header are needed together".to_owned());
        }
        if let Some(everybody) = addresses.iter().find(|a| a.ends_with("/0")) {
            return Err(format!("{everybody} would trust everybody"));
        }
        let mut malformed = Vec::new();
        let set = CidrSet::from_strings(addresses, &mut malformed);
        if !malformed.is_empty() {
            return Err(format!("malformed address in {addresses:?}"));
        }
        let header = header
            .parse()
            .map_err(|_| format!("malformed header name: {header}"))?;
        Ok(Self {
            addresses: set,
            header,
        })
    }

    /// The source of a connection from `neighbour` that sent `headers`.
    ///
    /// Anyone can send the header, so it only counts from the proxy. A proxy
    /// that finds one already there adds its own behind it, so the last
    /// address is the one the proxy itself saw.
    pub(crate) fn resolve(&self, neighbour: SocketAddr, headers: &HeaderMap) -> RemoteAddr {
        let mut remote_addr = RemoteAddr::from(neighbour);
        if !self.addresses.contains(canonicalize(neighbour.ip())) {
            return remote_addr;
        }

        let stated = headers
            .get_all(&self.header)
            .iter()
            .next_back()
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.rsplit(',').next())
            .and_then(|value| parse_ip(value.trim()));
        if let Some(client) = stated {
            remote_addr.client = canonicalize(client);
        }
        remote_addr
    }
}

/// Some proxies add the port.
fn parse_ip(value: &str) -> Option<IpAddr> {
    value
        .parse()
        .or_else(|_| value.parse().map(|addr: SocketAddr| addr.ip()))
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROXY: &str = "10.0.0.7:4000";
    const STRANGER: &str = "203.0.113.9:4000";

    fn client(neighbour: &str, header_lines: &[&str]) -> String {
        let proxy = TrustedProxy::new(&["10.0.0.7".to_owned()], "X-Client").unwrap();
        let mut headers = HeaderMap::new();
        for line in header_lines {
            headers.append("x-client", line.parse().unwrap());
        }
        let remote_addr = proxy.resolve(neighbour.parse().unwrap(), &headers);
        remote_addr.ip().to_string()
    }

    #[test]
    fn the_header_counts_from_the_proxy_only() {
        assert_eq!(client(PROXY, &["198.51.100.4"]), "198.51.100.4");
        assert_eq!(
            client("[::ffff:10.0.0.7]:1", &["198.51.100.4"]),
            "198.51.100.4"
        );
        assert_eq!(client(STRANGER, &["198.51.100.4"]), "203.0.113.9");
        assert_eq!(client("10.0.0.8:1", &["198.51.100.4"]), "10.0.0.8");
    }

    #[test]
    fn what_the_client_put_in_front_does_not_count() {
        assert_eq!(client(PROXY, &["1.1.1.1, 198.51.100.4"]), "198.51.100.4");
        assert_eq!(client(PROXY, &["1.1.1.1", "198.51.100.4"]), "198.51.100.4");
    }

    #[test]
    fn spellings_of_an_address() {
        assert_eq!(client(PROXY, &["2001:db8::1"]), "2001:db8::1");
        assert_eq!(client(PROXY, &["198.51.100.4:5000"]), "198.51.100.4");
        assert_eq!(client(PROXY, &["[2001:db8::1]:5000"]), "2001:db8::1");
        assert_eq!(client(PROXY, &["::ffff:198.51.100.4"]), "198.51.100.4");
    }

    #[test]
    fn without_a_usable_header_it_is_the_proxy() {
        assert_eq!(client(PROXY, &[]), "10.0.0.7");
        assert_eq!(client(PROXY, &["unknown"]), "10.0.0.7");
        assert_eq!(client(PROXY, &["198.51.100.4, "]), "10.0.0.7");
    }

    #[test]
    fn the_log_does_not_name_the_client() {
        let proxy = TrustedProxy::new(&["10.0.0.7".to_owned()], "X-Client").unwrap();
        let mut headers = HeaderMap::new();
        headers.append("x-client", "198.51.100.4".parse().unwrap());
        let remote_addr = proxy.resolve(PROXY.parse().unwrap(), &headers);
        assert_eq!(remote_addr.to_string(), PROXY);
        assert_eq!(format!("{remote_addr:?}"), PROXY);
    }

    #[test]
    fn mistakes_are_refused() {
        let new = |addresses: &[&str], header| {
            let addresses: Vec<String> = addresses.iter().map(|&a| a.to_owned()).collect();
            TrustedProxy::new(&addresses, header)
        };
        assert!(new(&["10.0.0.0/24", "fd00::1"], "X-Client").is_ok());
        assert!(new(&[], "X-Client").is_err());
        assert!(new(&["10.0.0.7"], "").is_err());
        assert!(new(&["10.0.0.7"], "X Client").is_err());
        assert!(new(&["10.0.0"], "X-Client").is_err());
        assert!(new(&["0.0.0.0/0"], "X-Client").is_err());
    }
}
