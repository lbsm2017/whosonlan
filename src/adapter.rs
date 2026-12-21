//! Network interfaces: which adapter to scan from, its address, subnet, MAC and gateway.

use std::net::Ipv4Addr;

use crate::cidr::Subnet;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::list;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::list;

#[derive(Debug, Clone)]
pub struct Iface {
    pub name: String,
    pub ip: Ipv4Addr,
    pub subnet: Subnet,
    pub mac: Option<[u8; 6]>,
    pub gateway: Option<Ipv4Addr>,
    /// Lower is preferred (the OS route metric, or its equivalent).
    pub metric: u32,
}

/// Picks the interface to scan: by name if given, else the lowest-metric adapter with a gateway.
pub fn pick<'a>(ifaces: &'a [Iface], wanted: Option<&str>) -> Option<&'a Iface> {
    if let Some(w) = wanted {
        let w = w.to_lowercase();
        return ifaces
            .iter()
            .find(|i| i.name.to_lowercase() == w)
            .or_else(|| ifaces.iter().find(|i| i.name.to_lowercase().contains(&w)));
    }
    ifaces
        .iter()
        .filter(|i| i.gateway.is_some())
        .min_by_key(|i| i.metric)
}
