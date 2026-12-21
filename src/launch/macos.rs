//! macOS: `/usr/bin/open` opens URLs in the default browser, `/usr/bin/pbcopy` sets the clipboard.

use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::process::{Command, Stdio};

use super::web_url;

const OPEN: &str = "/usr/bin/open";
const PBCOPY: &str = "/usr/bin/pbcopy";

/// Opens `http(s)://ip[:port]/` in the default browser.
pub fn open_web(ip: Ipv4Addr, port: u16, tls: bool) -> io::Result<()> {
    Command::new(OPEN)
        .arg(web_url(ip, port, tls))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(drop)
}

/// Copies `ip` to the clipboard.
pub fn copy_ip(ip: Ipv4Addr) -> io::Result<()> {
    let mut child = Command::new(PBCOPY)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(ip.to_string().as_bytes())?;
    }
    child.wait().map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers_exist() {
        assert!(std::path::Path::new(OPEN).is_file());
        assert!(std::path::Path::new(PBCOPY).is_file());
    }
}
