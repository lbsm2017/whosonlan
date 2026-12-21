//! macOS host discovery without root.
//!
//! macOS has no `SendARP`, and raw ARP needs `/dev/bpf` (root only). Instead, an empty UDP
//! datagram is sent to every target: before the kernel can deliver it, it has to ARP-resolve the
//! address, so live devices appear in the kernel's ARP table within milliseconds. The table is
//! read (via `sysctl`) every few tens of milliseconds and each new device is reported at once.
//! Silent addresses get two more nudges, for devices that missed the first ARP request.
//!
//! The datagrams go to the discard port (9) and carry no data.

use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use super::{Mac, valid_unicast};
use crate::cidr::Subnet;
use crate::route;

const DISCARD_PORT: u16 = 9;
/// When each round of nudges is sent, counted from the start of the sweep.
const ROUNDS: [Duration; 3] = [Duration::ZERO, Duration::from_millis(400), Duration::from_millis(1200)];
/// How long to keep watching the ARP table (ARP replies on a LAN take milliseconds; the last
/// round leaves a device about a second to answer).
const SWEEP: Duration = Duration::from_millis(2400);
const POLL: Duration = Duration::from_millis(40);

pub fn sweep(
    targets: &[Ipv4Addr],
    src: Ipv4Addr,
    done: &AtomicUsize,
    cancel: &AtomicBool,
    found: &(dyn Fn(Ipv4Addr, Mac) + Sync),
) {
    let wanted: HashSet<Ipv4Addr> = targets.iter().copied().collect();
    let mut seen: HashSet<Ipv4Addr> = HashSet::new();
    let sock = UdpSocket::bind(SocketAddrV4::new(src, 0)).ok();
    let start = Instant::now();
    let mut round = 0;
    while !cancel.load(Ordering::Relaxed) {
        let elapsed = start.elapsed();
        while let Some(at) = ROUNDS.get(round)
            && elapsed >= *at
        {
            if let Some(s) = &sock {
                for ip in targets.iter().filter(|ip| !seen.contains(ip)) {
                    // Errors are expected (EHOSTDOWN once an address failed to resolve).
                    let _ = s.send_to(&[], SocketAddrV4::new(*ip, DISCARD_PORT));
                }
            }
            round += 1;
        }
        for (ip, mac) in route::sys::arp_table() {
            if wanted.contains(&ip) && valid_unicast(mac) && seen.insert(ip) {
                found(ip, mac);
            }
        }
        // Progress is time-based here: every target is in flight from the first round.
        let share = targets.len() as u128 * elapsed.min(SWEEP).as_millis() / SWEEP.as_millis();
        done.store(usize::try_from(share).unwrap_or(targets.len()).min(targets.len()), Ordering::Relaxed);
        if elapsed >= SWEEP {
            break;
        }
        thread::sleep(POLL);
    }
    done.store(targets.len(), Ordering::Relaxed);
}

/// Resolved ARP-table entries inside `subnet`.
///
/// Unlike Windows, macOS does not expose whether a cached entry is still reachable, so a device
/// that left the network can be listed until its entry expires (up to 20 minutes).
pub fn neighbors(subnet: Subnet) -> Vec<(Ipv4Addr, Mac)> {
    route::sys::arp_table()
        .into_iter()
        .filter(|(ip, mac)| subnet.contains(*ip) && valid_unicast(*mac))
        .collect()
}
