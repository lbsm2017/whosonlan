//! macOS interface discovery: `getifaddrs` for addresses and MACs, the routing table for gateways.
#![allow(unsafe_code)]

use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::net::Ipv4Addr;

use super::Iface;
use crate::cidr::Subnet;
use crate::route::{self, RTF_IFSCOPE};

#[derive(Default)]
struct Entry {
    ip: Option<(Ipv4Addr, u8)>,
    mac: Option<[u8; 6]>,
}

/// Lists interfaces that are up and running, are not loopback or point-to-point (VPN tunnels),
/// and have a usable IPv4 address. The one carrying the primary default route is preferred.
pub fn list() -> Result<Vec<Iface>, String> {
    let mut by_name: HashMap<String, Entry> = HashMap::new();
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: out-pointer receives a list we free with freeifaddrs below.
    if unsafe { libc::getifaddrs(&raw mut ifap) } != 0 {
        return Err(format!("getifaddrs failed: {}", std::io::Error::last_os_error()));
    }
    let mut cur = ifap;
    let mut guard = 0;
    while !cur.is_null() && guard < 1024 {
        guard += 1;
        // SAFETY: `cur` is a node of the list getifaddrs returned, which stays valid until freed.
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        let flags = ifa.ifa_flags;
        let wanted = libc::IFF_UP | libc::IFF_RUNNING;
        let unwanted = libc::IFF_LOOPBACK | libc::IFF_POINTOPOINT;
        if ifa.ifa_name.is_null()
            || ifa.ifa_addr.is_null()
            || flags & wanted.cast_unsigned() != wanted.cast_unsigned()
            || flags & unwanted.cast_unsigned() != 0
        {
            continue;
        }
        // SAFETY: non-null, NUL-terminated interface name owned by the list.
        let name = unsafe { CStr::from_ptr(ifa.ifa_name) }.to_string_lossy().into_owned();
        // SAFETY: non-null sockaddr owned by the list; sa_family is valid for every family.
        let family = i32::from(unsafe { (*ifa.ifa_addr).sa_family });
        if family == libc::AF_INET && !ifa.ifa_netmask.is_null() {
            // SAFETY: the family says both are sockaddr_in.
            let (addr, mask) = unsafe {
                (*ifa.ifa_addr.cast::<libc::sockaddr_in>(), *ifa.ifa_netmask.cast::<libc::sockaddr_in>())
            };
            let ip = Ipv4Addr::from(addr.sin_addr.s_addr.to_ne_bytes());
            let mask = u32::from_be(mask.sin_addr.s_addr);
            let prefix = u8::try_from(mask.count_ones()).unwrap_or(0);
            let contiguous = mask.leading_ones() == mask.count_ones();
            let e = by_name.entry(name).or_default();
            if e.ip.is_none() && contiguous && !ip.is_link_local() && !ip.is_loopback() && !ip.is_unspecified() {
                e.ip = Some((ip, prefix));
            }
        } else if family == libc::AF_LINK {
            // SAFETY: the family says this is a sockaddr_dl; LLADDR follows the name in sdl_data,
            // and the copy is bounded by the lengths the structure itself reports.
            let mac = unsafe {
                let dl = &*ifa.ifa_addr.cast::<libc::sockaddr_dl>();
                let (nlen, alen) = (usize::from(dl.sdl_nlen), usize::from(dl.sdl_alen));
                let total = usize::from(dl.sdl_len);
                let data_off = std::mem::offset_of!(libc::sockaddr_dl, sdl_data);
                (alen == 6 && data_off + nlen + 6 <= total).then(|| {
                    let base = ifa.ifa_addr.cast::<u8>().add(data_off + nlen);
                    let mut m = [0u8; 6];
                    std::ptr::copy_nonoverlapping(base, m.as_mut_ptr(), 6);
                    m
                })
            };
            by_name.entry(name).or_default().mac = mac;
        }
    }
    // SAFETY: `ifap` came from getifaddrs and is freed exactly once; no node is used afterwards.
    unsafe { libc::freeifaddrs(ifap) };

    // Default routes per interface index. The unscoped one is the system's primary route.
    let mut gateways: HashMap<u16, (Ipv4Addr, bool)> = HashMap::new();
    for r in route::sys::routes().unwrap_or_default() {
        if let Some(gw) = r.default_gateway() {
            let primary = r.flags & RTF_IFSCOPE == 0;
            let slot = gateways.entry(r.index).or_insert((gw, primary));
            if primary && !slot.1 {
                *slot = (gw, true);
            }
        }
    }

    let mut out = Vec::new();
    for (name, e) in by_name {
        let Some((ip, prefix)) = e.ip else { continue };
        let Some(subnet) = Subnet::containing(ip, prefix) else { continue };
        let gateway = index_of(&name).and_then(|i| gateways.get(&i).copied());
        out.push(Iface {
            name,
            ip,
            subnet,
            mac: e.mac,
            gateway: gateway.map(|(g, _)| g),
            metric: match gateway {
                Some((_, true)) => 0,
                Some((_, false)) => 10,
                None => 100,
            },
        });
    }
    out.sort_by(|a, b| a.metric.cmp(&b.metric).then_with(|| a.name.cmp(&b.name)));
    Ok(out)
}

fn index_of(name: &str) -> Option<u16> {
    let c = CString::new(name).ok()?;
    // SAFETY: valid NUL-terminated string; returns 0 if there is no such interface.
    let i = unsafe { libc::if_nametoindex(c.as_ptr()) };
    u16::try_from(i).ok().filter(|i| *i != 0)
}
