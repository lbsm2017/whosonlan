//! The discovery pipeline, streaming: every device is enriched the moment it is found.
//!
//! ```text
//!   neighbor cache ─┐                       ┌─► mDNS      ─┐
//!   (instant)       ├─► found(ip, mac) ─────┼─► NetBIOS   ─┼─► Scan (live device list)
//!   ARP sweep ──────┘   first time only     ├─► reverse DNS┤
//!   (256 workers)                           └─► web ports ─┘
//! ```
//!
//! Live devices answer ARP within milliseconds while silent addresses hold a worker for the OS
//! timeout (about 3 s), so names and web ports are done long before the sweep ends: a scan takes
//! about as long as the ARP sweep alone, and the interactive view can show devices immediately.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::adapter::Iface;
use crate::cidr::Subnet;
use crate::names::{self, Source};
use crate::table::Device;
use crate::{arp, oui, web};

/// How long each device gets to answer name queries, counted from when it was found.
const NAME_BUDGET: Duration = Duration::from_millis(1200);

/// A scan in progress (or finished), shared between the scanning threads and the UI.
#[derive(Debug)]
pub struct Scan {
    state: Mutex<State>,
    me: Ipv4Addr,
    gateway: Option<Ipv4Addr>,
    arp_done: AtomicUsize,
    arp_total: usize,
    /// Bumped on every change so a UI can redraw only when something new arrived.
    version: AtomicUsize,
    finished: AtomicBool,
    cancel: AtomicBool,
    started: Instant,
    took: Mutex<Option<Duration>>,
}

#[derive(Debug, Default)]
struct State {
    devices: BTreeMap<Ipv4Addr, Device>,
    /// Rank of the name each device currently shows (see `Source::rank`; 0 = local fallback).
    name_rank: HashMap<Ipv4Addr, u8>,
}

/// Starts scanning `subnet` through `iface` on a background thread and returns immediately.
pub fn start(iface: &Iface, subnet: Subnet, check_web: bool) -> io::Result<Arc<Scan>> {
    let targets: Vec<Ipv4Addr> = subnet.hosts().filter(|ip| *ip != iface.ip).collect();
    let scan = Arc::new(Scan {
        state: Mutex::new(State::default()),
        me: iface.ip,
        gateway: iface.gateway,
        arp_done: AtomicUsize::new(0),
        arp_total: targets.len(),
        version: AtomicUsize::new(0),
        finished: AtomicBool::new(false),
        cancel: AtomicBool::new(false),
        started: Instant::now(),
        took: Mutex::new(None),
    });
    let worker = Arc::clone(&scan);
    let own_mac = iface.mac;
    thread::Builder::new()
        .name("scan".into())
        .spawn(move || worker.run(&targets, subnet, own_mac, check_web))?;
    Ok(scan)
}

impl Scan {
    /// The devices found so far, sorted by IP.
    pub fn devices(&self) -> Vec<Device> {
        self.state.lock().map(|s| s.devices.values().cloned().collect()).unwrap_or_default()
    }

    pub fn count(&self) -> usize {
        self.state.lock().map_or(0, |s| s.devices.len())
    }

    pub fn version(&self) -> usize {
        self.version.load(Ordering::Relaxed)
    }

    /// ARP sweep progress as (addresses done, addresses total).
    pub fn arp_progress(&self) -> (usize, usize) {
        (self.arp_done.load(Ordering::Relaxed).min(self.arp_total), self.arp_total)
    }

    pub fn finished(&self) -> bool {
        self.finished.load(Ordering::Relaxed)
    }

    /// Asks every stage to stop early (used when a rescan replaces this scan).
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }

    /// Time the scan took, or has been running so far.
    pub fn elapsed(&self) -> Duration {
        self.took.lock().ok().and_then(|t| *t).unwrap_or_else(|| self.started.elapsed())
    }

    /// Blocks until the scan is finished, calling `tick` about every 100 ms.
    pub fn wait(&self, tick: &dyn Fn(&Self)) {
        while !self.finished() {
            tick(self);
            thread::sleep(Duration::from_millis(100));
        }
    }

    fn run(&self, targets: &[Ipv4Addr], subnet: Subnet, own_mac: Option<arp::Mac>, check_web: bool) {
        let (mdns_tx, mdns_rx) = mpsc::channel();
        let (nbns_tx, nbns_rx) = mpsc::channel();
        let (dns_tx, dns_rx) = mpsc::channel();
        let (web_tx, web_rx) = mpsc::channel::<(Ipv4Addr, u16)>();
        let bind = self.me;
        let cancel = &self.cancel;
        let named: names::Sink<'_> = &|ip, name, src| self.named(ip, &name, src);

        thread::scope(|s| {
            for (source, rx) in [(Source::Mdns, mdns_rx), (Source::NetBios, nbns_rx), (Source::Dns, dns_rx)] {
                s.spawn(move || names::stream(source, &rx, bind, NAME_BUDGET, cancel, named));
            }
            if check_web {
                s.spawn(move || web::stream(web_rx, cancel, &|ip, port| self.web_open(ip, port)));
            }

            let senders: [&Sender<Ipv4Addr>; 3] = [&mdns_tx, &nbns_tx, &dns_tx];
            let found = |ip: Ipv4Addr, mac: Option<arp::Mac>| {
                if !self.add(ip, mac) {
                    return; // already known: enrichment is under way
                }
                for tx in senders {
                    let _ = tx.send(ip);
                }
                if check_web {
                    for port in web::PORTS {
                        let _ = web_tx.send((ip, port));
                    }
                }
            };
            found(self.me, own_mac);
            for (ip, mac) in arp::neighbors(&subnet) {
                if ip != self.me {
                    found(ip, Some(mac));
                }
            }
            arp::sweep(targets, self.me, &self.arp_done, cancel, &|ip, mac| found(ip, Some(mac)));
            // Closing the channels lets each stage finish its in-flight queries and return.
            drop((mdns_tx, nbns_tx, dns_tx, web_tx));
        });

        if let Ok(mut t) = self.took.lock() {
            *t = Some(self.started.elapsed());
        }
        self.finished.store(true, Ordering::Relaxed);
        self.bump();
    }

    fn bump(&self) {
        self.version.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a newly found device; returns false if it was already known.
    fn add(&self, ip: Ipv4Addr, mac: Option<arp::Mac>) -> bool {
        let Ok(mut s) = self.state.lock() else { return false };
        if s.devices.contains_key(&ip) {
            return false;
        }
        let is_self = ip == self.me;
        let fallback = is_self.then(|| std::env::var("COMPUTERNAME").ok()).flatten();
        if fallback.is_some() {
            s.name_rank.insert(ip, 0);
        }
        s.devices.insert(
            ip,
            Device {
                ip,
                mac,
                name: fallback,
                vendor: mac.and_then(oui::vendor),
                random_mac: mac.is_some_and(oui::is_random),
                web: Vec::new(),
                tag: if is_self {
                    Some("this PC")
                } else if Some(ip) == self.gateway {
                    Some("gateway")
                } else {
                    None
                },
            },
        );
        drop(s);
        self.bump();
        true
    }

    /// Applies a resolved name if it outranks the one the device already shows.
    fn named(&self, ip: Ipv4Addr, raw: &str, source: Source) {
        let name = names::tidy(raw);
        if name.is_empty() {
            return;
        }
        let Ok(mut s) = self.state.lock() else { return };
        let rank = source.rank();
        if s.name_rank.get(&ip).is_some_and(|&r| r >= rank) {
            return;
        }
        let Some(d) = s.devices.get_mut(&ip) else { return };
        d.name = Some(name);
        s.name_rank.insert(ip, rank);
        drop(s);
        self.bump();
    }

    fn web_open(&self, ip: Ipv4Addr, port: u16) {
        let Ok(mut s) = self.state.lock() else { return };
        let Some(d) = s.devices.get_mut(&ip) else { return };
        if !d.web.contains(&port) {
            d.web.push(port);
            web::sort(&mut d.web);
        }
        drop(s);
        self.bump();
    }
}
