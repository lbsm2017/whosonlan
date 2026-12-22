//! Decoder for BSD routing messages, as macOS returns them from `sysctl(NET_RT_DUMP)` (the routing
//! table, for the default gateway) and `sysctl(NET_RT_FLAGS, RTF_LLINFO)` (the ARP table).
//!
//! The buffer comes from the kernel, but the hardware addresses in ARP entries were chosen by
//! remote devices, so decoding is total: checked access only, and a malformed message ends the walk.

use std::net::Ipv4Addr;

/// `rtm_addrs` bits, in the order the socket addresses follow the header.
const RTA_COUNT: u32 = 8;
const RTA_DST: u32 = 0x1;
const RTA_GATEWAY: u32 = 0x2;
const RTA_NETMASK: u32 = 0x4;

const AF_INET: u8 = 2;
const AF_LINK: u8 = 18;

pub const RTF_GATEWAY: i32 = 0x2;
pub const RTF_LLINFO: i32 = 0x400;
pub const RTF_IFSCOPE: i32 = 0x0100_0000;

/// Hard cap on how many messages one dump may contain.
const MAX_MESSAGES: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gateway {
    Ip(Ipv4Addr),
    /// A link-layer address: the MAC of an ARP entry (`None` while unresolved).
    Link(Option<[u8; 6]>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Route {
    /// Interface index (`rtm_index`).
    pub index: u16,
    pub flags: i32,
    pub dst: Option<Ipv4Addr>,
    pub gateway: Option<Gateway>,
    /// `None` when absent; a zero-length mask (the default route's) decodes as 0.0.0.0.
    pub netmask: Option<Ipv4Addr>,
}

impl Route {
    /// True for a default route (0.0.0.0/0) through an IPv4 gateway.
    #[must_use]
    pub fn default_gateway(&self) -> Option<Ipv4Addr> {
        let is_default = self.dst == Some(Ipv4Addr::UNSPECIFIED)
            && self.netmask.unwrap_or(Ipv4Addr::UNSPECIFIED) == Ipv4Addr::UNSPECIFIED;
        match self.gateway {
            Some(Gateway::Ip(gw)) if is_default && self.flags & RTF_GATEWAY != 0 && !gw.is_unspecified() => Some(gw),
            _ => None,
        }
    }

    /// The (IP, MAC) of a resolved ARP entry.
    #[must_use]
    pub fn arp_entry(&self) -> Option<(Ipv4Addr, [u8; 6])> {
        match (self.dst, self.gateway) {
            (Some(ip), Some(Gateway::Link(Some(mac)))) => Some((ip, mac)),
            _ => None,
        }
    }
}

/// Splits a sysctl routing dump into messages. `header_len` is `size_of::<rt_msghdr>()`.
#[must_use]
pub fn parse(buf: &[u8], header_len: usize) -> Vec<Route> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while out.len() < MAX_MESSAGES {
        let Some(len) = u16_at(buf, pos).map(usize::from) else { break };
        if len < header_len {
            break; // zero or truncated length: the rest cannot be framed reliably
        }
        let Some(msg) = buf.get(pos..pos + len) else { break };
        if let Some(r) = parse_message(msg, header_len) {
            out.push(r);
        }
        pos += len;
    }
    out
}

fn parse_message(msg: &[u8], header_len: usize) -> Option<Route> {
    let index = u16_at(msg, 4)?;
    let flags = i32_at(msg, 8)?;
    let addrs = u32::from_ne_bytes(msg.get(12..16)?.try_into().ok()?);
    let mut r = Route { index, flags, dst: None, gateway: None, netmask: None };
    let mut pos = header_len;
    for bit in 0..RTA_COUNT {
        let which = 1u32 << bit;
        if addrs & which == 0 {
            continue;
        }
        let sa_len = usize::from(*msg.get(pos)?);
        let sa = msg.get(pos..pos + sa_len)?;
        match which {
            RTA_DST => r.dst = inet(sa),
            RTA_GATEWAY => r.gateway = gateway(sa),
            RTA_NETMASK => r.netmask = Some(mask(sa)),
            _ => {}
        }
        pos += align(sa_len);
    }
    Some(r)
}

/// Socket addresses are padded to 4-byte multiples; an empty one still takes 4 bytes.
fn align(len: usize) -> usize {
    if len == 0 { 4 } else { 1 + ((len - 1) | 3) }
}

/// `sockaddr_in` (also `sockaddr_inarp`): family at 1, address at 4..8.
fn inet(sa: &[u8]) -> Option<Ipv4Addr> {
    (*sa.get(1)? == AF_INET).then_some(())?;
    let a: [u8; 4] = sa.get(4..8)?.try_into().ok()?;
    Some(Ipv4Addr::from(a))
}

fn gateway(sa: &[u8]) -> Option<Gateway> {
    match *sa.get(1)? {
        AF_INET => inet(sa).map(Gateway::Ip),
        AF_LINK => Some(Gateway::Link(link_addr(sa))),
        _ => None,
    }
}

/// `sockaddr_dl`: name length at 5, address length at 6, data (name, then address) from 8.
fn link_addr(sa: &[u8]) -> Option<[u8; 6]> {
    let nlen = usize::from(*sa.get(5)?);
    let alen = usize::from(*sa.get(6)?);
    if alen != 6 {
        return None;
    }
    sa.get(8 + nlen..8 + nlen + 6)?.try_into().ok()
}

/// Netmasks may be shortened to their significant bytes; missing bytes are zero.
fn mask(sa: &[u8]) -> Ipv4Addr {
    let mut a = [0u8; 4];
    for (i, b) in a.iter_mut().enumerate() {
        *b = sa.get(4 + i).copied().unwrap_or(0);
    }
    Ipv4Addr::from(a)
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn i32_at(b: &[u8], at: usize) -> Option<i32> {
    Some(i32::from_ne_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// Reading the tables from the kernel.
#[cfg(target_os = "macos")]
pub mod sys {
    #![allow(unsafe_code)]

    use std::io;
    use std::net::Ipv4Addr;

    use super::{RTF_LLINFO, Route, parse};

    const NET_RT_DUMP: libc::c_int = 1;
    const NET_RT_FLAGS: libc::c_int = 2;
    /// Refuse absurd table sizes (a /20 ARP table is well under 1 MB).
    const MAX_TABLE: usize = 16 * 1024 * 1024;

    /// The IPv4 routing table.
    pub fn routes() -> io::Result<Vec<Route>> {
        dump(NET_RT_DUMP, 0)
    }

    /// Resolved entries of the IPv4 ARP table.
    pub fn arp_table() -> Vec<(Ipv4Addr, [u8; 6])> {
        dump(NET_RT_FLAGS, RTF_LLINFO).map(|r| r.iter().filter_map(Route::arp_entry).collect()).unwrap_or_default()
    }

    fn dump(what: libc::c_int, arg: libc::c_int) -> io::Result<Vec<Route>> {
        let mut mib = [libc::CTL_NET, libc::PF_ROUTE, 0, libc::AF_INET, what, arg];
        let mib_len = libc::c_uint::try_from(mib.len()).map_err(io::Error::other)?;
        for _ in 0..4 {
            let mut size: libc::size_t = 0;
            // SAFETY: size query: null buffer, valid out-pointer for the needed size.
            let rc = unsafe {
                libc::sysctl(mib.as_mut_ptr(), mib_len, std::ptr::null_mut(), &raw mut size, std::ptr::null_mut(), 0)
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            if size > MAX_TABLE {
                return Err(io::Error::other("routing table too large"));
            }
            // Headroom: the table can grow between the two calls.
            let mut buf = vec![0u8; size + size / 4 + 1024];
            let mut len = buf.len();
            // SAFETY: `buf` is writable for `len` bytes; the kernel writes at most `len` and
            // stores the byte count written back into `len`.
            let rc = unsafe {
                libc::sysctl(mib.as_mut_ptr(), mib_len, buf.as_mut_ptr().cast(), &raw mut len, std::ptr::null_mut(), 0)
            };
            if rc == 0 {
                buf.truncate(len);
                return Ok(parse(&buf, size_of::<libc::rt_msghdr>()));
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::ENOMEM) {
                return Err(err);
            }
        }
        Err(io::Error::other("routing table kept growing"))
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    const HDR: usize = 92; // size_of::<rt_msghdr>() on macOS

    fn sin(ip: [u8; 4]) -> Vec<u8> {
        let mut s = vec![16, AF_INET, 0, 0];
        s.extend_from_slice(&ip);
        s.extend_from_slice(&[0; 8]);
        s
    }

    fn sdl(name: &[u8], mac: Option<[u8; 6]>) -> Vec<u8> {
        let alen = if mac.is_some() { 6 } else { 0 };
        let mut s = vec![0, AF_LINK, 4, 0, 6, u8::try_from(name.len()).expect("short"), alen, 0];
        s.extend_from_slice(name);
        if let Some(m) = mac {
            s.extend_from_slice(&m);
        }
        while s.len() < 20 {
            s.push(0);
        }
        s[0] = u8::try_from(s.len()).expect("short");
        s
    }

    fn msg(index: u16, flags: i32, addrs: u32, sockaddrs: &[Vec<u8>]) -> Vec<u8> {
        let mut m = vec![0u8; HDR];
        m[4..6].copy_from_slice(&index.to_ne_bytes());
        m[8..12].copy_from_slice(&flags.to_ne_bytes());
        m[12..16].copy_from_slice(&addrs.to_ne_bytes());
        for sa in sockaddrs {
            let start = m.len();
            m.extend_from_slice(sa);
            m.resize(start + align(sa.len()), 0);
        }
        let len = u16::try_from(m.len()).expect("short");
        m[0..2].copy_from_slice(&len.to_ne_bytes());
        m
    }

    #[test]
    fn default_route_and_arp_entries() {
        let mac = [0xdc, 0xa6, 0x32, 1, 2, 3];
        let mut buf = msg(4, RTF_GATEWAY | 1, RTA_DST | RTA_GATEWAY | RTA_NETMASK, &[sin([0; 4]), sin([192, 168, 1, 1]), vec![0]]);
        buf.extend(msg(4, RTF_LLINFO, RTA_DST | RTA_GATEWAY, &[sin([192, 168, 1, 42]), sdl(b"en0", Some(mac))]));
        buf.extend(msg(4, RTF_LLINFO, RTA_DST | RTA_GATEWAY, &[sin([192, 168, 1, 77]), sdl(b"en0", None)]));
        let r = parse(&buf, HDR);
        assert_eq!(r.len(), 3);
        assert_eq!(r[0].default_gateway(), Some(Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(r[0].index, 4);
        assert_eq!(r[1].arp_entry(), Some((Ipv4Addr::new(192, 168, 1, 42), mac)));
        assert_eq!(r[2].arp_entry(), None, "an unresolved entry has no MAC");
        assert_eq!(r[1].default_gateway(), None);
    }

    #[test]
    fn subnet_route_is_not_default() {
        let m = msg(4, RTF_GATEWAY, RTA_DST | RTA_GATEWAY | RTA_NETMASK, &[sin([10, 0, 0, 0]), sin([192, 168, 1, 1]), sin([255, 0, 0, 0])]);
        assert_eq!(parse(&m, HDR)[0].default_gateway(), None);
    }

    #[test]
    fn malformed_dumps_never_panic() {
        let good = msg(1, RTF_LLINFO, RTA_DST | RTA_GATEWAY, &[sin([192, 168, 1, 42]), sdl(b"en0", Some([2; 6]))]);
        for cut in 0..good.len() {
            let _ = parse(&good[..cut], HDR);
        }
        let mut lying = good.clone();
        lying[HDR] = 200; // sockaddr claims to run past the message
        assert_eq!(parse(&lying, HDR), vec![]);
        let mut zero = good;
        zero[0] = 0;
        zero[1] = 0; // zero-length message must not loop forever
        assert_eq!(parse(&zero, HDR), vec![]);
    }
}
