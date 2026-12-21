//! Network interface discovery via `GetAdaptersAddresses`.
//!
//! All `unsafe` here is confined to walking the linked lists the OS returns in a buffer we own.
#![allow(unsafe_code)]

use std::net::Ipv4Addr;
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
    GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses, IF_TYPE_PPP, IF_TYPE_SOFTWARE_LOOPBACK,
    IF_TYPE_TUNNEL, IP_ADAPTER_ADDRESSES_LH,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN, SOCKET_ADDRESS};

use crate::cidr::Subnet;

#[derive(Debug, Clone)]
pub struct Iface {
    pub name: String,
    pub ip: Ipv4Addr,
    pub subnet: Subnet,
    pub mac: Option<[u8; 6]>,
    pub gateway: Option<Ipv4Addr>,
    pub metric: u32,
}

/// Lists IPv4 adapters that are up, are not loopback/tunnel/PPP, and have a usable unicast address.
pub fn list() -> Result<Vec<Iface>, String> {
    let flags = GAA_FLAG_INCLUDE_GATEWAYS
        | GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST
        | GAA_FLAG_SKIP_DNS_SERVER;
    // u64 elements give the 8-byte alignment the structures need.
    let mut buf: Vec<u64> = vec![0; 16 * 1024 / 8];
    let mut ok = false;
    for _ in 0..4 {
        let mut size = u32::try_from(buf.len() * 8).map_err(|_| "adapter buffer too large")?;
        // SAFETY: `buf` is a writable, 8-byte aligned allocation of exactly `size` bytes; the OS
        // writes at most `size` bytes and reports the required size on ERROR_BUFFER_OVERFLOW.
        let rc = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_INET),
                flags,
                ptr::null(),
                buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &raw mut size,
            )
        };
        if rc == ERROR_SUCCESS {
            ok = true;
            break;
        }
        if rc != ERROR_BUFFER_OVERFLOW || size > 4 * 1024 * 1024 {
            return Err(format!("GetAdaptersAddresses failed (error {rc})"));
        }
        buf = vec![0; (size as usize).div_ceil(8) + 64];
    }
    if !ok {
        return Err("GetAdaptersAddresses: adapter list kept growing".into());
    }

    let mut out = Vec::new();
    let mut cur = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    let mut guard = 0;
    while !cur.is_null() && guard < 256 {
        guard += 1;
        // SAFETY: `cur` is either the start of `buf` (filled by a successful call) or a `Next`
        // pointer the OS stored inside `buf`; `buf` outlives this loop and is not mutated.
        let a = unsafe { &*cur };
        cur = a.Next;
        if a.OperStatus != IfOperStatusUp
            || matches!(a.IfType, IF_TYPE_SOFTWARE_LOOPBACK | IF_TYPE_TUNNEL | IF_TYPE_PPP)
        {
            continue;
        }
        let Some((ip, prefix)) = first_ipv4_unicast(a) else { continue };
        let Some(subnet) = Subnet::containing(ip, prefix) else { continue };
        out.push(Iface {
            name: wide_to_string(a.FriendlyName),
            ip,
            subnet,
            mac: (a.PhysicalAddressLength == 6).then(|| {
                let p = a.PhysicalAddress;
                [p[0], p[1], p[2], p[3], p[4], p[5]]
            }),
            gateway: first_gateway(a),
            metric: a.Ipv4Metric,
        });
    }
    Ok(out)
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

fn first_ipv4_unicast(a: &IP_ADAPTER_ADDRESSES_LH) -> Option<(Ipv4Addr, u8)> {
    let mut u = a.FirstUnicastAddress;
    let mut guard = 0;
    while !u.is_null() && guard < 64 {
        guard += 1;
        // SAFETY: list node inside the OS-filled buffer owned by `list()`.
        let node = unsafe { &*u };
        u = node.Next;
        if let Some(ip) = sockaddr_v4(&node.Address)
            && !ip.is_link_local()
            && !ip.is_loopback()
            && !ip.is_unspecified()
        {
            return Some((ip, node.OnLinkPrefixLength));
        }
    }
    None
}

fn first_gateway(a: &IP_ADAPTER_ADDRESSES_LH) -> Option<Ipv4Addr> {
    let mut g = a.FirstGatewayAddress;
    let mut guard = 0;
    while !g.is_null() && guard < 64 {
        guard += 1;
        // SAFETY: list node inside the OS-filled buffer owned by `list()`.
        let node = unsafe { &*g };
        g = node.Next;
        if let Some(ip) = sockaddr_v4(&node.Address).filter(|ip| !ip.is_unspecified()) {
            return Some(ip);
        }
    }
    None
}

fn sockaddr_v4(sa: &SOCKET_ADDRESS) -> Option<Ipv4Addr> {
    let len = usize::try_from(sa.iSockaddrLength).ok()?;
    if sa.lpSockaddr.is_null() || len < size_of::<SOCKADDR_IN>() {
        return None;
    }
    // SAFETY: non-null and at least `sizeof(SOCKADDR_IN)` bytes per the OS-reported length;
    // read_unaligned avoids assuming alignment of the embedded sockaddr.
    let sin = unsafe { ptr::read_unaligned(sa.lpSockaddr.cast::<SOCKADDR_IN>()) };
    if sin.sin_family != AF_INET {
        return None;
    }
    // SAFETY: every bit pattern of the IN_ADDR union is a valid u32.
    let raw = unsafe { sin.sin_addr.S_un.S_addr };
    Some(Ipv4Addr::from(raw.to_ne_bytes()))
}

fn wide_to_string(p: windows_sys::core::PWSTR) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    // SAFETY: the OS guarantees a NUL-terminated UTF-16 string; we cap the scan at 256 units.
    while len < 256 && unsafe { *p.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: `len` units were just read successfully from `p`.
    let units = unsafe { std::slice::from_raw_parts(p, len) };
    String::from_utf16_lossy(units)
}
