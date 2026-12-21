//! Opening a device's web page and copying to the clipboard.
//!
//! Hardening: the programs are started by absolute path from the Windows directories (no PATH or
//! current-directory lookup, so no binary planting), without a shell, and the only argument is a
//! URL built from our own `Ipv4Addr` and port, never from text a device sent.
#![allow(unsafe_code)]

use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use windows_sys::Win32::System::SystemInformation::{GetSystemDirectoryW, GetWindowsDirectoryW};

/// Opens `http(s)://ip[:port]/` in the default browser.
pub fn open_web(ip: Ipv4Addr, port: u16, tls: bool) -> io::Result<()> {
    let url = web_url(ip, port, tls);
    Command::new(windows_dir()?.join("explorer.exe"))
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(drop)
}

/// Copies `ip` to the clipboard via the system `clip.exe`.
pub fn copy_ip(ip: Ipv4Addr) -> io::Result<()> {
    let mut child = Command::new(system_dir()?.join("clip.exe"))
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(ip.to_string().as_bytes())?;
    }
    child.wait().map(drop)
}

#[must_use]
pub fn web_url(ip: Ipv4Addr, port: u16, tls: bool) -> String {
    match (tls, port) {
        (false, 80) => format!("http://{ip}/"),
        (true, 443) => format!("https://{ip}/"),
        (false, p) => format!("http://{ip}:{p}/"),
        (true, p) => format!("https://{ip}:{p}/"),
    }
}

type DirFn = unsafe extern "system" fn(windows_sys::core::PWSTR, u32) -> u32;

fn windows_dir() -> io::Result<PathBuf> {
    query_dir(GetWindowsDirectoryW)
}

fn system_dir() -> io::Result<PathBuf> {
    query_dir(GetSystemDirectoryW)
}

fn query_dir(f: DirFn) -> io::Result<PathBuf> {
    let mut buf = [0u16; 512];
    // SAFETY: `buf` is writable for the stated number of UTF-16 units; the API returns the number of
    // units written (excluding NUL), or a larger value / 0 on failure, both checked below.
    let n = unsafe { f(buf.as_mut_ptr(), 512) } as usize;
    let units = buf.get(..n).filter(|_| n > 0 && n < 512).ok_or_else(io::Error::last_os_error)?;
    Ok(PathBuf::from(String::from_utf16_lossy(units)))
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

    #[test]
    fn system_dirs_are_absolute() {
        assert!(windows_dir().expect("windows dir").join("explorer.exe").is_file());
        assert!(system_dir().expect("system dir").join("clip.exe").is_file());
    }
}
