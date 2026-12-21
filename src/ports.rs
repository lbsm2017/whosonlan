//! TCP connect port scanning (no raw packets, no admin rights) with cancellation and live results.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

/// Ports checked by the quick scan: common services plus the ones IoT/home devices use.
pub const COMMON: &[(u16, &str)] = &[
    (21, "ftp"), (22, "ssh"), (23, "telnet"), (25, "smtp"), (53, "dns"), (80, "http"), (81, "http-alt"),
    (110, "pop3"), (111, "rpcbind"), (135, "msrpc"), (139, "netbios"), (143, "imap"), (389, "ldap"),
    (443, "https"), (445, "smb"), (502, "modbus"), (515, "lpd"), (548, "afp"), (554, "rtsp"),
    (587, "submission"), (631, "ipp"), (993, "imaps"), (995, "pop3s"), (1080, "socks"), (1400, "sonos"),
    (1433, "mssql"), (1723, "pptp"), (1880, "node-red"), (1883, "mqtt"), (1900, "upnp"), (2000, "cisco-sccp"),
    (2049, "nfs"), (2323, "telnet-alt"), (3000, "http-dev"), (3306, "mysql"), (3389, "rdp"),
    (3483, "slimproto"), (4840, "opc-ua"), (5000, "http-alt"), (5001, "https-alt"), (5060, "sip"),
    (5357, "wsd"), (5432, "postgres"), (5555, "adb"), (5900, "vnc"), (6053, "esphome"), (6379, "redis"),
    (6466, "androidtv"), (6600, "mpd"), (6668, "tuya"), (7000, "airplay"), (7080, "http-alt"),
    (7681, "ttyd"), (8000, "http-alt"), (8001, "http-alt"), (8008, "cast-http"), (8009, "cast"),
    (8080, "http-proxy"), (8081, "http-alt"), (8086, "influxdb"), (8088, "http-alt"),
    (8123, "home-assistant"), (8291, "winbox"), (8443, "https-alt"), (8554, "rtsp-alt"),
    (8728, "routeros-api"), (8883, "mqtts"), (8888, "http-alt"), (8899, "hf-serial/solarman"),
    (9000, "http-alt"), (9001, "http-alt"), (9090, "http-alt"), (9100, "jetdirect"), (9443, "https-alt"),
    (10000, "webmin"), (32400, "plex"), (49152, "upnp"), (62078, "iphone-sync"),
];

/// Ports whose service speaks HTTP (worth a `GET /`).
pub const HTTP: &[u16] = &[
    80, 81, 591, 1400, 1880, 3000, 5000, 7080, 8000, 8001, 8008, 8080, 8081, 8086, 8088, 8123, 8888, 9000,
    9001, 9090, 32400,
];

/// Ports that speak TLS (we do not decrypt them; they are only reported).
pub const TLS: &[u16] = &[443, 993, 995, 5001, 8443, 8883, 9443, 10000];

#[must_use]
pub fn service(port: u16) -> &'static str {
    COMMON.iter().find(|(p, _)| *p == port).map_or("", |(_, s)| s)
}

#[must_use]
pub fn quick_list() -> Vec<u16> {
    COMMON.iter().map(|(p, _)| *p).collect()
}

#[must_use]
pub fn full_list() -> Vec<u16> {
    (1..=u16::MAX).collect()
}

/// Shared progress of a running scan, readable from the UI thread.
#[derive(Debug, Default)]
pub struct Progress {
    pub done: AtomicUsize,
    pub open: Mutex<Vec<u16>>,
    pub cancel: AtomicBool,
}

/// Connect-scans `ports` on `ip`. Open ports are appended to `progress.open` as they are found.
pub fn scan(ip: Ipv4Addr, ports: &[u16], timeout: Duration, workers: usize, progress: &Progress) {
    let next = AtomicUsize::new(0);
    thread::scope(|s| {
        for _ in 0..workers.clamp(1, ports.len().max(1)) {
            let spawned = thread::Builder::new().stack_size(64 * 1024).spawn_scoped(s, || {
                while !progress.cancel.load(Ordering::Relaxed) {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(&port) = ports.get(i) else { break };
                    let addr = SocketAddr::V4(SocketAddrV4::new(ip, port));
                    if TcpStream::connect_timeout(&addr, timeout).is_ok()
                        && let Ok(mut o) = progress.open.lock()
                    {
                        o.push(port);
                        o.sort_unstable();
                    }
                    progress.done.fetch_add(1, Ordering::Relaxed);
                }
            });
            if spawned.is_err() {
                break;
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_are_consistent() {
        let q = quick_list();
        let mut sorted = q.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), q.len(), "COMMON has duplicates");
        assert_eq!(service(22), "ssh");
        assert_eq!(service(8899), "hf-serial/solarman");
        assert_eq!(service(4), "");
        assert_eq!(full_list().len(), 65_535);
        assert!(HTTP.iter().all(|p| !TLS.contains(p)));
    }

    #[test]
    fn scan_finds_a_local_listener() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = l.local_addr().expect("addr").port();
        let p = Progress::default();
        scan(Ipv4Addr::LOCALHOST, &[port, 1], Duration::from_millis(300), 4, &p);
        assert_eq!(*p.open.lock().expect("lock"), vec![port]);
        assert_eq!(p.done.load(Ordering::Relaxed), 2);
    }
}
