//! Client address ranges a route accepts, such as a provider's outbound ranges.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use ipnet::IpNet;

/// An address range in prefix notation, such as `192.0.2.0/24`.
///
/// An IPv4 client that reaches the proxy as an IPv4-mapped IPv6 address is
/// matched against IPv4 ranges.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientNetwork {
    network: IpNet,
}

/// Why a client network could not be parsed.
#[derive(Debug, PartialEq, Eq)]
pub struct InvalidClientNetwork {
    text: String,
    reason: String,
}

impl fmt::Display for InvalidClientNetwork {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "invalid client network {:?} ({}), expected an address and prefix length such as 192.0.2.0/24",
            self.text, self.reason
        )
    }
}

impl std::error::Error for InvalidClientNetwork {}

impl FromStr for ClientNetwork {
    type Err = InvalidClientNetwork;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let network = text
            .trim()
            .parse::<IpNet>()
            .map_err(|error| InvalidClientNetwork {
                text: text.to_string(),
                reason: error.to_string(),
            })?;
        Ok(ClientNetwork { network })
    }
}

impl fmt::Display for ClientNetwork {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.network.fmt(formatter)
    }
}

impl ClientNetwork {
    /// Whether `client_address` lies inside this network.
    #[must_use]
    pub fn contains(&self, client_address: IpAddr) -> bool {
        self.network.contains(&comparable_address(client_address))
    }
}

fn comparable_address(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(ipv6) => ipv6.to_ipv4_mapped().map_or(address, IpAddr::V4),
        IpAddr::V4(_) => address,
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use std::net::Ipv4Addr;

    use proptest::prelude::*;

    use super::ClientNetwork;

    fn network(text: &str) -> ClientNetwork {
        text.parse().unwrap()
    }

    fn address(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn an_address_inside_the_network_is_contained() {
        let anthropic = network("160.79.104.0/21");

        assert!(anthropic.contains(address("160.79.104.1")));
        assert!(anthropic.contains(address("160.79.111.254")));
    }

    #[test]
    fn an_address_just_outside_the_network_is_not() {
        let anthropic = network("160.79.104.0/21");

        assert!(!anthropic.contains(address("160.79.112.0")));
        assert!(!anthropic.contains(address("160.79.103.255")));
    }

    #[test]
    fn an_ipv4_client_seen_as_an_ipv6_mapped_address_still_matches() {
        assert!(network("153.61.208.0/20").contains(address("::ffff:153.61.223.9")));
    }

    #[test]
    fn ipv6_networks_match_ipv6_clients_only() {
        let documentation = network("2001:db8::/32");

        assert!(documentation.contains(address("2001:db8:1::1")));
        assert!(!documentation.contains(address("2001:db9::1")));
        assert!(!documentation.contains(address("192.0.2.1")));
    }

    #[test]
    fn a_zero_length_prefix_contains_every_address_of_its_family() {
        assert!(network("0.0.0.0/0").contains(address("203.0.113.7")));
        assert!(!network("0.0.0.0/0").contains(address("2001:db8::1")));
    }

    #[test]
    fn malformed_networks_are_rejected() {
        for text in [
            "160.79.104.0",
            "160.79.104.0/33",
            "not-an-address/8",
            "10.0.0.0/x",
        ] {
            assert!(
                text.parse::<ClientNetwork>().is_err(),
                "{text} should be rejected"
            );
        }
    }

    #[test]
    fn a_network_displays_as_it_was_written() {
        assert_eq!(network("160.79.104.0/21").to_string(), "160.79.104.0/21");
    }

    proptest! {
        #[test]
        fn a_network_parses_back_from_its_display(octets in any::<[u8; 4]>(), prefix in 0u8..=32) {
            let parsed: ClientNetwork = format!("{}/{prefix}", Ipv4Addr::from(octets)).parse().unwrap();

            prop_assert_eq!(parsed.to_string().parse::<ClientNetwork>().unwrap(), parsed);
        }

        #[test]
        fn a_network_contains_its_own_address(octets in any::<[u8; 4]>(), prefix in 0u8..=32) {
            let address = Ipv4Addr::from(octets);
            let parsed: ClientNetwork = format!("{address}/{prefix}").parse().unwrap();

            prop_assert!(parsed.contains(IpAddr::V4(address)));
        }

        #[test]
        fn an_ipv4_client_matches_the_same_with_or_without_ipv6_mapping(
            network_octets in any::<[u8; 4]>(),
            prefix in 0u8..=32,
            client_octets in any::<[u8; 4]>(),
        ) {
            let parsed: ClientNetwork = format!("{}/{prefix}", Ipv4Addr::from(network_octets)).parse().unwrap();
            let client = Ipv4Addr::from(client_octets);

            prop_assert_eq!(
                parsed.contains(IpAddr::V4(client)),
                parsed.contains(IpAddr::V6(client.to_ipv6_mapped()))
            );
        }

        #[test]
        fn a_prefix_longer_than_the_address_is_refused(octets in any::<[u8; 4]>(), prefix in 33u16..=999) {
            let text = format!("{}/{prefix}", Ipv4Addr::from(octets));

            prop_assert!(text.parse::<ClientNetwork>().is_err());
        }
    }
}
