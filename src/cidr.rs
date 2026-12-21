//! IPv4 subnet arithmetic. Pure and safe; no I/O.

use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

/// Largest network scanned automatically (more hosts => narrowed to the local /24).
pub const AUTO_MIN_PREFIX: u8 = 22;
/// Largest network accepted even when requested explicitly (4094 hosts).
pub const HARD_MIN_PREFIX: u8 = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Subnet {
    network: Ipv4Addr,
    prefix: u8,
}

impl Subnet {
    /// Builds the subnet containing `addr`; `None` if `prefix > 32`.
    #[must_use]
    pub fn containing(addr: Ipv4Addr, prefix: u8) -> Option<Self> {
        (prefix <= 32).then(|| Self {
            network: Ipv4Addr::from(u32::from(addr) & mask(prefix)),
            prefix,
        })
    }

    #[must_use]
    pub fn prefix(self) -> u8 {
        self.prefix
    }

    /// Number of scannable host addresses (excludes network/broadcast except for /31 and /32).
    #[must_use]
    pub fn host_count(self) -> u64 {
        match self.prefix {
            32 => 1,
            31 => 2,
            p => (1u64 << (32 - p)) - 2,
        }
    }

    /// Iterates the scannable host addresses in ascending order.
    pub fn hosts(self) -> impl Iterator<Item = Ipv4Addr> + use<> {
        let net = u64::from(u32::from(self.network));
        let size = 1u64 << (32 - u32::from(self.prefix));
        let (first, last) = match self.prefix {
            32 => (net, net),
            31 => (net, net + 1),
            _ => (net + 1, net + size - 2),
        };
        (first..=last).filter_map(|v| u32::try_from(v).ok().map(Ipv4Addr::from))
    }

    #[must_use]
    pub fn contains(self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & mask(self.prefix) == u32::from(self.network)
    }

    /// True when `other` lies entirely inside `self`.
    #[must_use]
    pub fn covers(self, other: Subnet) -> bool {
        other.prefix >= self.prefix && self.contains(other.network)
    }
}

impl fmt::Display for Subnet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

impl FromStr for Subnet {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        if s.len() > 18 {
            return Err("subnet is too long; expected a.b.c.d/nn".into());
        }
        let (ip, prefix) = s.split_once('/').unwrap_or((s, "24"));
        let ip: Ipv4Addr = ip
            .parse()
            .map_err(|_| format!("invalid IPv4 address '{ip}'"))?;
        let prefix: u8 = prefix
            .parse()
            .ok()
            .filter(|p| *p <= 32)
            .ok_or_else(|| format!("invalid prefix length '{prefix}' (0-32)"))?;
        Subnet::containing(ip, prefix).ok_or_else(|| "invalid subnet".into())
    }
}

fn mask(prefix: u8) -> u32 {
    match prefix {
        0 => 0,
        p if p >= 32 => u32::MAX,
        p => u32::MAX << (32 - u32::from(p)),
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn net(s: &str) -> Subnet {
        s.parse().expect("valid subnet")
    }

    #[test]
    fn slash24_hosts_exclude_network_and_broadcast() {
        let n = net("192.168.1.153/24");
        assert_eq!(n.to_string(), "192.168.1.0/24");
        let hosts: Vec<_> = n.hosts().collect();
        assert_eq!(hosts.len(), 254);
        assert_eq!(n.host_count(), 254);
        assert_eq!(hosts.first(), Some(&Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(hosts.last(), Some(&Ipv4Addr::new(192, 168, 1, 254)));
    }

    #[test]
    fn slash22_spans_four_octets() {
        let n = net("10.0.5.9/22");
        assert_eq!(n.to_string(), "10.0.4.0/22");
        assert_eq!(n.hosts().count(), 1022);
        assert!(n.contains(Ipv4Addr::new(10, 0, 7, 255)));
        assert!(!n.contains(Ipv4Addr::new(10, 0, 8, 0)));
    }

    #[test]
    fn point_to_point_and_single_host() {
        assert_eq!(net("10.0.0.0/31").hosts().count(), 2);
        assert_eq!(net("10.0.0.7/32").hosts().collect::<Vec<_>>(), vec![Ipv4Addr::new(10, 0, 0, 7)]);
    }

    #[test]
    fn parse_rejects_garbage() {
        for bad in ["", "1.2.3/24", "1.2.3.4/33", "1.2.3.4/x", "999.1.1.1/24", "1.2.3.4/24/1", "a.b.c.d.e.f.g.h.i.j.k"] {
            assert!(bad.parse::<Subnet>().is_err(), "{bad} should be rejected");
        }
    }

    #[test]
    fn covers_only_nested_subnets() {
        let lan = net("192.168.0.0/16");
        assert!(lan.covers(net("192.168.1.0/24")));
        assert!(!net("192.168.1.0/24").covers(lan));
        assert!(!lan.covers(net("10.0.0.0/24")));
    }

    #[test]
    fn host_iteration_at_slash0_does_not_overflow() {
        let all = net("0.0.0.0/0");
        assert_eq!(all.host_count(), (1u64 << 32) - 2);
        assert_eq!(all.hosts().next(), Some(Ipv4Addr::new(0, 0, 0, 1)));
    }
}
