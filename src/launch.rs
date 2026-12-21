//! Opening a device's web page and copying its IP to the clipboard.
//!
//! Hardening, on every platform: the helper programs are started by absolute path (no PATH or
//! current-directory lookup, so no binary planting), without a shell, and the only input they get
//! is text built from our own `Ipv4Addr` and port number, never from anything a device sent.
//!
//! Each platform provides `open_web(ip, port, tls)` and `copy_ip(ip)`.

use std::net::Ipv4Addr;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{copy_ip, open_web};

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::{copy_ip, open_web};

#[must_use]
pub fn web_url(ip: Ipv4Addr, port: u16, tls: bool) -> String {
    match (tls, port) {
        (false, 80) => format!("http://{ip}/"),
        (true, 443) => format!("https://{ip}/"),
        (false, p) => format!("http://{ip}:{p}/"),
        (true, p) => format!("https://{ip}:{p}/"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_are_built_from_numbers_only() {
        let ip = Ipv4Addr::new(192, 168, 1, 157);
        assert_eq!(web_url(ip, 80, false), "http://192.168.1.157/");
        assert_eq!(web_url(ip, 443, true), "https://192.168.1.157/");
        assert_eq!(web_url(ip, 8123, false), "http://192.168.1.157:8123/");
        assert_eq!(web_url(ip, 8443, true), "https://192.168.1.157:8443/");
    }
}
