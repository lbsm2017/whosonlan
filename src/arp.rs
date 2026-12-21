//! Host discovery: parallel `SendARP` sweep plus the OS neighbor cache.
#![allow(unsafe_code)]

use std::net::Ipv4Addr;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;

use windows_sys::Win32::Foundation::{ERROR_SUCCESS, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIpNetTable2, MIB_IPNET_ROW2, MIB_IPNET_TABLE2, SendARP,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, NlnsReachable};

use crate::cidr::Subnet;

pub type Mac = [u8; 6];

const MAX_WORKERS: usize = 256;
const WORKER_STACK: usize = 64 * 1024;

/// ARP-resolves every target in parallel and calls `found` from a worker thread the moment a
/// device answers (live devices reply in milliseconds; silent addresses block for the OS timeout
/// of about 3 s, so streaming lets the caller enrich devices while the sweep is still waiting).
/// `done` counts finished addresses; `cancel` makes the workers stop taking new addresses.
pub fn sweep(
    targets: &[Ipv4Addr],
    src: Ipv4Addr,
    done: &AtomicUsize,
    cancel: &AtomicBool,
    found: &(dyn Fn(Ipv4Addr, Mac) + Sync),
) {
    let next = AtomicUsize::new(0);
    let workers = targets.len().clamp(1, MAX_WORKERS);

    thread::scope(|s| {
        let work = || {
            while !cancel.load(Ordering::Relaxed) {
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some(&ip) = targets.get(i) else { break };
                if let Some(mac) = resolve(ip, src) {
                    found(ip, mac);
                }
                done.fetch_add(1, Ordering::Relaxed);
            }
        };
        let mut spawned = 0;
        for _ in 0..workers {
            let ok = thread::Builder::new()
                .stack_size(WORKER_STACK)
                .spawn_scoped(s, work)
                .is_ok();
            if !ok {
                break; // thread limit reached: the ones already running share the work
            }
            spawned += 1;
        }
        if spawned == 0 {
            work();
        }
    });
}

/// One blocking ARP request (the OS retries internally; ~1-3 s for silent addresses).
fn resolve(ip: Ipv4Addr, src: Ipv4Addr) -> Option<Mac> {
    let mut mac = [0u8; 8];
    let mut len: u32 = 8;
    // SAFETY: `mac` is an 8-byte writable buffer and `len` tells the OS its size; addresses are
    // passed in network byte order as IPAddr expects.
    let rc = unsafe {
        SendARP(
            u32::from_ne_bytes(ip.octets()),
            u32::from_ne_bytes(src.octets()),
            mac.as_mut_ptr().cast(),
            &raw mut len,
        )
    };
    if rc != NO_ERROR || len != 6 {
        return None;
    }
    let m: Mac = [mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]];
    valid_unicast(m).then_some(m)
}

/// Entries of the OS neighbor cache that are currently Reachable and inside `subnet`.
pub fn neighbors(subnet: &Subnet) -> Vec<(Ipv4Addr, Mac)> {
    let mut table: *mut MIB_IPNET_TABLE2 = ptr::null_mut();
    // SAFETY: out-pointer receives an OS-allocated table we free below with FreeMibTable.
    let rc = unsafe { GetIpNetTable2(AF_INET, &raw mut table) };
    if rc != ERROR_SUCCESS || table.is_null() {
        return Vec::new();
    }
    let mut out = Vec::new();
    // SAFETY: on success `table` points to a header followed by `NumEntries` contiguous rows.
    let rows: &[MIB_IPNET_ROW2] = unsafe {
        let n = (*table).NumEntries as usize;
        std::slice::from_raw_parts(ptr::addr_of!((*table).Table).cast::<MIB_IPNET_ROW2>(), n.min(65_536))
    };
    for r in rows {
        if r.State != NlnsReachable || r.PhysicalAddressLength != 6 {
            continue;
        }
        // SAFETY: si_family is valid for every variant; Ipv4 is read only when it says AF_INET.
        let ip = unsafe {
            if r.Address.si_family != AF_INET {
                continue;
            }
            Ipv4Addr::from(r.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes())
        };
        let p = r.PhysicalAddress;
        let mac: Mac = [p[0], p[1], p[2], p[3], p[4], p[5]];
        if subnet.contains(ip) && valid_unicast(mac) {
            out.push((ip, mac));
        }
    }
    // SAFETY: `table` came from GetIpNetTable2 and is freed exactly once; `rows` is not used after.
    unsafe { FreeMibTable(table.cast()) };
    out
}

/// Rejects all-zero, broadcast and multicast hardware addresses.
#[must_use]
pub fn valid_unicast(m: Mac) -> bool {
    m != [0; 6] && m != [0xff; 6] && m[0] & 0x01 == 0
}

#[cfg(test)]
mod tests {
    use super::valid_unicast;

    #[test]
    fn mac_filter() {
        assert!(valid_unicast([0x24, 0x0a, 0xc4, 1, 2, 3]));
        assert!(!valid_unicast([0; 6]));
        assert!(!valid_unicast([0xff; 6]));
        assert!(!valid_unicast([0x01, 0x00, 0x5e, 0, 0, 1])); // IPv4 multicast
    }
}
