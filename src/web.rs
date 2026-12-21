//! Web UI detection: TCP connect only (no request is sent), short timeout, bounded parallelism.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Receiver;
use std::thread;
use std::time::Duration;

pub const PORTS: [u16; 3] = [80, 443, 8080];
const TIMEOUT: Duration = Duration::from_millis(350);
const MAX_WORKERS: usize = 96;

/// Connect-checks every (host, port) job that arrives on `jobs`, as it arrives, and calls `open`
/// for each port that accepts. Returns once `jobs` is closed and drained.
pub fn stream(jobs: Receiver<(Ipv4Addr, u16)>, cancel: &AtomicBool, open: &(dyn Fn(Ipv4Addr, u16) + Sync)) {
    let jobs = Mutex::new(jobs);
    thread::scope(|s| {
        let work = || {
            loop {
                // The lock is held only while waiting for the next job, never during a connect.
                let next = match jobs.lock() {
                    Ok(rx) => rx.recv(),
                    Err(_) => break,
                };
                let Ok((ip, port)) = next else { break };
                if cancel.load(Ordering::Relaxed) {
                    continue; // drain without connecting
                }
                let addr = SocketAddr::V4(SocketAddrV4::new(ip, port));
                if TcpStream::connect_timeout(&addr, TIMEOUT).is_ok() {
                    open(ip, port);
                }
            }
        };
        let mut spawned = 0;
        for _ in 0..MAX_WORKERS {
            if thread::Builder::new().stack_size(64 * 1024).spawn_scoped(s, work).is_err() {
                break;
            }
            spawned += 1;
        }
        if spawned == 0 {
            work();
        }
    });
}

/// Sorts web ports into `PORTS` order (http, https, 8080) for display.
pub fn sort(ports: &mut [u16]) {
    ports.sort_by_key(|p| PORTS.iter().position(|x| x == p));
}

/// The URL a click should open, built only from our own address value (never from remote text).
#[must_use]
pub fn url(ip: Ipv4Addr, ports: &[u16]) -> Option<String> {
    if ports.contains(&80) {
        Some(format!("http://{ip}/"))
    } else if ports.contains(&443) {
        Some(format!("https://{ip}/"))
    } else if ports.contains(&8080) {
        Some(format!("http://{ip}:8080/"))
    } else {
        None
    }
}

#[must_use]
pub fn label(ports: &[u16]) -> String {
    ports
        .iter()
        .map(|p| match p {
            80 => "http".to_string(),
            443 => "https".to_string(),
            p => format!(":{p}"),
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_prefers_plain_http() {
        let ip = Ipv4Addr::new(192, 168, 1, 7);
        assert_eq!(url(ip, &[80, 443]).as_deref(), Some("http://192.168.1.7/"));
        assert_eq!(url(ip, &[443]).as_deref(), Some("https://192.168.1.7/"));
        assert_eq!(url(ip, &[8080]).as_deref(), Some("http://192.168.1.7:8080/"));
        assert_eq!(url(ip, &[]), None);
        assert_eq!(label(&[80, 443, 8080]), "http https :8080");
    }
}
