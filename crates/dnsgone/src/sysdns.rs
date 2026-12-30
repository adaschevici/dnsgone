//! The resolver addresses this machine is configured to use.
//!
//! The list is only read. No command is run and nothing is changed, so
//! this needs no privileges and has no side effects.
//!
//! - Linux, macOS and other Unix systems: `/etc/resolv.conf`. On Linux with
//!   systemd-resolved that file names the local stub (`127.0.0.53`), so the
//!   upstream list in `/run/systemd/resolve/resolv.conf` is read instead.
//! - Windows: there is no file. The DNS servers of every network adapter
//!   that is up are asked of the system (`GetAdaptersAddresses`, through
//!   the `ipconfig` crate, which holds the `unsafe` code that call needs),
//!   in the order of the adapters' route metrics.
//! - Elsewhere: not implemented; `--resolver` gives the list by hand.
//!
//! Known gaps: per-domain resolvers (VPN rules, macOS scoped resolvers,
//! Windows name resolution policy), and DNS settings inside a browser.

use std::net::IpAddr;

use anyhow::Result;

/// Most resolver addresses taken from one source. The C library reads three.
pub const MAX_RESOLVERS: usize = 16;

/// Largest resolver file that is read, in bytes.
#[cfg(unix)]
const MAX_FILE_BYTES: u64 = 64 * 1024;

/// A resolver list and where it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemResolvers {
    /// Addresses in the order the system tries them.
    pub addresses: Vec<IpAddr>,
    /// Where the list was read from: a file, the network adapters, or
    /// `--resolver`.
    pub source: String,
}

/// Extracts the `nameserver` addresses from the text of a `resolv.conf`.
///
/// The text is untrusted: lines that do not parse are skipped, an IPv6 zone
/// (`fe80::1%eth0`) is dropped, and at most [`MAX_RESOLVERS`] distinct
/// addresses are returned.
#[cfg(any(unix, test))]
pub fn parse_resolv_conf(text: &str) -> Vec<IpAddr> {
    let mut addresses = Vec::new();
    for line in text.lines() {
        let mut words = line.split_whitespace();
        if words.next() != Some("nameserver") {
            continue;
        }
        let Some(word) = words.next() else {
            continue;
        };
        let without_zone = word.split_once('%').map_or(word, |(addr, _)| addr);
        let Ok(addr) = without_zone.parse::<IpAddr>() else {
            continue;
        };
        if !addresses.contains(&addr) {
            addresses.push(addr);
        }
        if addresses.len() >= MAX_RESOLVERS {
            break;
        }
    }
    addresses
}

/// Reads the system resolver list.
#[cfg(unix)]
pub fn read() -> Result<SystemResolvers> {
    use anyhow::Context;

    const MAIN: &str = "/etc/resolv.conf";
    const RESOLVED_UPSTREAM: &str = "/run/systemd/resolve/resolv.conf";

    let text = read_capped(MAIN).with_context(|| format!("cannot read {MAIN}"))?;
    let addresses = parse_resolv_conf(&text);

    // A list of loopback addresses only is a local stub. systemd-resolved
    // publishes what the stub forwards to in a second file.
    if !addresses.is_empty()
        && addresses.iter().all(IpAddr::is_loopback)
        && let Ok(text) = read_capped(RESOLVED_UPSTREAM)
    {
        let upstream = parse_resolv_conf(&text);
        if !upstream.is_empty() {
            return Ok(SystemResolvers {
                addresses: upstream,
                source: RESOLVED_UPSTREAM.to_owned(),
            });
        }
    }
    Ok(SystemResolvers {
        addresses,
        source: MAIN.to_owned(),
    })
}

/// What is needed from one network adapter to build the resolver list.
#[cfg(any(windows, test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterDns {
    /// The adapter is connected and usable.
    pub up: bool,
    /// The loopback adapter.
    pub loopback: bool,
    /// Route metric; the system prefers the adapter with the lowest.
    pub metric: u32,
    /// DNS servers set on the adapter, in order.
    pub servers: Vec<IpAddr>,
}

/// Site-local addresses Windows lists as DNS servers on an adapter that has
/// IPv6 but was given no IPv6 resolver. They were deprecated in 2004 (RFC
/// 3879) and nothing answers there.
#[cfg(any(windows, test))]
fn is_placeholder(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V6(v6) => matches!(v6.segments(), [0xfec0, 0, 0, 0xffff, 0, 0, 0, 1..=3]),
        IpAddr::V4(_) => false,
    }
}

/// Builds the resolver list from the adapters: adapters that are up, most
/// preferred first, their servers in order, without duplicates, placeholder
/// or unspecified addresses, and at most [`MAX_RESOLVERS`] of them.
///
/// Adapter data comes from the system, but a VPN client or a DHCP server
/// decides what is in it, so it is treated like any other input.
#[cfg(any(windows, test))]
pub fn from_adapters(mut adapters: Vec<AdapterDns>) -> Vec<IpAddr> {
    adapters.retain(|adapter| adapter.up && !adapter.loopback);
    // Stable, so adapters with the same metric keep the system's order.
    adapters.sort_by_key(|adapter| adapter.metric);
    let mut addresses = Vec::new();
    for addr in adapters.iter().flat_map(|adapter| adapter.servers.iter()) {
        if addr.is_unspecified() || is_placeholder(*addr) || addresses.contains(addr) {
            continue;
        }
        addresses.push(*addr);
        if addresses.len() >= MAX_RESOLVERS {
            break;
        }
    }
    addresses
}

/// Reads the system resolver list.
#[cfg(windows)]
pub fn read() -> Result<SystemResolvers> {
    use ipconfig::{IfType, OperStatus};

    let adapters = ipconfig::get_adapters()
        .map_err(|err| anyhow::anyhow!("cannot read the network adapters: {err}"))?;
    let adapters = adapters
        .iter()
        .map(|adapter| AdapterDns {
            up: adapter.oper_status() == OperStatus::IfOperStatusUp,
            loopback: adapter.if_type() == IfType::SoftwareLoopback,
            // A resolver is reached over IPv4 or IPv6; the better of the
            // two metrics says how much the system prefers the adapter.
            metric: adapter.ipv4_metric().min(adapter.ipv6_metric()),
            servers: adapter.dns_servers().to_vec(),
        })
        .collect();
    Ok(SystemResolvers {
        addresses: from_adapters(adapters),
        source: "the network adapters".to_owned(),
    })
}

/// Reads the system resolver list.
#[cfg(not(any(unix, windows)))]
pub fn read() -> Result<SystemResolvers> {
    anyhow::bail!(
        "reading the system resolver list is not supported on this platform yet; \
         pass the addresses with --resolver, for example --resolver 1.1.1.1"
    )
}

/// Reads a small text file, refusing anything larger than the cap.
#[cfg(unix)]
fn read_capped(path: &str) -> std::io::Result<String> {
    use std::io::Read;

    let file = std::fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "file is larger than 64 KiB",
        ));
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ips(list: &[&str]) -> Vec<IpAddr> {
        list.iter().map(|s| s.parse().unwrap()).collect()
    }

    #[test]
    fn nameserver_lines_are_read_in_order() {
        let text = "# Generated by NetworkManager\n\
                    search lan example.net\n\
                    nameserver 192.168.1.1\n\
                    \tnameserver   1.1.1.1   # trailing words are ignored\n\
                    nameserver 2606:4700:4700::1111\n\
                    options edns0 trust-ad\n";
        assert_eq!(
            parse_resolv_conf(text),
            ips(&["192.168.1.1", "1.1.1.1", "2606:4700:4700::1111"])
        );
    }

    #[test]
    fn comments_bad_lines_and_duplicates_are_skipped() {
        let text = "#nameserver 9.9.9.9\n\
                    ; nameserver 9.9.9.9\n\
                    nameserver\n\
                    nameserver not-an-address\n\
                    nameserver 1.1.1.1.1\n\
                    nameserver 999.1.1.1\n\
                    nameservers 9.9.9.9\n\
                    NAMESERVER 9.9.9.9\n\
                    nameserver 1.1.1.1\r\n\
                    nameserver 1.1.1.1\n";
        assert_eq!(parse_resolv_conf(text), ips(&["1.1.1.1"]));
        assert!(parse_resolv_conf("").is_empty());
        assert!(parse_resolv_conf("\u{0}\u{1b}[2J\n\n\n").is_empty());
    }

    #[test]
    fn an_ipv6_zone_is_dropped() {
        assert_eq!(
            parse_resolv_conf("nameserver fe80::1%eth0\nnameserver fe80::2%\n"),
            ips(&["fe80::1", "fe80::2"])
        );
    }

    #[test]
    fn the_number_of_addresses_is_capped() {
        let text: String = (0..200)
            .map(|i| format!("nameserver 10.0.0.{i}\n"))
            .collect();
        assert_eq!(parse_resolv_conf(&text).len(), MAX_RESOLVERS);
    }

    fn adapter(up: bool, metric: u32, servers: &[&str]) -> AdapterDns {
        AdapterDns {
            up,
            loopback: false,
            metric,
            servers: ips(servers),
        }
    }

    #[test]
    fn adapters_are_read_in_order_of_preference() {
        let list = from_adapters(vec![
            adapter(true, 50, &["192.168.1.1", "1.1.1.1"]),
            adapter(true, 5, &["10.2.0.1"]),
            adapter(true, 50, &["9.9.9.9"]),
        ]);
        // The VPN adapter with the lowest metric first; equal metrics keep
        // the order the system gave.
        assert_eq!(
            list,
            ips(&["10.2.0.1", "192.168.1.1", "1.1.1.1", "9.9.9.9"])
        );
    }

    #[test]
    fn adapters_that_are_down_or_loopback_do_not_count() {
        let mut loopback = adapter(true, 1, &["127.0.0.1"]);
        loopback.loopback = true;
        let list = from_adapters(vec![
            adapter(false, 1, &["208.67.222.222"]),
            loopback,
            adapter(true, 25, &["192.168.1.1"]),
        ]);
        assert_eq!(list, ips(&["192.168.1.1"]));
        assert!(from_adapters(vec![]).is_empty());
        assert!(from_adapters(vec![adapter(false, 1, &["1.1.1.1"])]).is_empty());
    }

    #[test]
    fn placeholders_duplicates_and_empty_addresses_are_skipped() {
        let list = from_adapters(vec![
            adapter(
                true,
                10,
                &[
                    "fec0:0:0:ffff::1",
                    "fec0:0:0:ffff::2",
                    "fec0:0:0:ffff::3",
                    "0.0.0.0",
                    "::",
                    "1.1.1.1",
                ],
            ),
            adapter(true, 20, &["1.1.1.1", "2606:4700:4700::1111"]),
        ]);
        assert_eq!(list, ips(&["1.1.1.1", "2606:4700:4700::1111"]));
        // Only those three addresses are placeholders.
        assert_eq!(
            from_adapters(vec![adapter(true, 1, &["fec0:0:0:ffff::4", "fec0::1"])]),
            ips(&["fec0:0:0:ffff::4", "fec0::1"])
        );
    }

    #[test]
    fn the_number_of_adapter_addresses_is_capped() {
        let adapters = (0..40u8)
            .map(|i| AdapterDns {
                up: true,
                loopback: false,
                metric: u32::from(i),
                servers: (0..10u8).map(|j| IpAddr::from([10, 0, i, j])).collect(),
            })
            .collect();
        assert_eq!(from_adapters(adapters).len(), MAX_RESOLVERS);
    }

    use proptest::prelude::*;

    proptest! {
        /// Whatever the adapters hold, the list is bounded, has no
        /// duplicates and no address that cannot be a resolver.
        #[test]
        fn any_adapters_give_a_bounded_clean_list(
            raw in proptest::collection::vec(
                (
                    any::<bool>(),
                    any::<bool>(),
                    any::<u32>(),
                    proptest::collection::vec(any::<IpAddr>(), 0..12),
                ),
                0..12,
            ),
        ) {
            let adapters = raw
                .into_iter()
                .map(|(up, loopback, metric, servers)| AdapterDns { up, loopback, metric, servers })
                .collect();
            let list = from_adapters(adapters);
            prop_assert!(list.len() <= MAX_RESOLVERS);
            for (index, addr) in list.iter().enumerate() {
                prop_assert!(!addr.is_unspecified());
                prop_assert!(!is_placeholder(*addr));
                prop_assert!(!list[..index].contains(addr));
            }
        }

        /// Any text gives a bounded list of distinct addresses.
        #[test]
        fn any_text_gives_a_bounded_list(text in "(?s).{0,400}") {
            let addresses = parse_resolv_conf(&text);
            prop_assert!(addresses.len() <= MAX_RESOLVERS);
        }

        /// Lines built from the words the format uses.
        #[test]
        fn resolv_conf_shaped_text_never_panics(
            lines in proptest::collection::vec(
                "(nameserver|search|options|#|;)?[ \t]{0,3}[0-9a-fx:.%/ -]{0,40}",
                0..40,
            ),
        ) {
            let addresses = parse_resolv_conf(&lines.join("\n"));
            prop_assert!(addresses.len() <= MAX_RESOLVERS);
        }
    }
}
