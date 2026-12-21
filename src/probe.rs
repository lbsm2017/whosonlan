//! Device identification: HTTP page title/server/login realm, passive service banners, vendor
//! discovery replies, and port/vendor signatures.
//!
//! All remote bytes are untrusted: reads are size-capped and time-limited, parsing uses checked
//! access only, and every string shown to the user goes through `table::sanitize`. No credentials
//! are ever sent, redirects are reported but never followed.

use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use crate::table::sanitize;

const HTTP_MAX: usize = 16 * 1024;
const BANNER_MAX: usize = 256;
const CONNECT_TIMEOUT: Duration = Duration::from_millis(800);
const HTTP_BUDGET: Duration = Duration::from_millis(2000);
const BANNER_WAIT: Duration = Duration::from_millis(900);
const HF_PORT: u16 = 48899;

/// What an HTTP server says about itself on `GET /`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct HttpInfo {
    pub status: u16,
    pub reason: String,
    pub server: Option<String>,
    pub title: Option<String>,
    pub realm: Option<String>,
    pub location: Option<String>,
}

impl HttpInfo {
    #[must_use]
    pub fn summary(&self) -> String {
        let mut parts = vec![format!("{} {}", self.status, self.reason).trim().to_string()];
        if let Some(t) = &self.title {
            parts.push(format!("\"{t}\""));
        }
        if let Some(s) = &self.server {
            parts.push(format!("server {s}"));
        }
        if let Some(r) = &self.realm {
            parts.push(format!("login \"{r}\""));
        }
        if let Some(l) = &self.location {
            parts.push(format!("-> {l}"));
        }
        parts.join(" · ")
    }
}

/// Fetches `/` over plain HTTP/1.0 and extracts identifying fields.
pub fn http(ip: Ipv4Addr, port: u16) -> Option<HttpInfo> {
    let deadline = Instant::now() + HTTP_BUDGET;
    let mut s = TcpStream::connect_timeout(&SocketAddr::V4(SocketAddrV4::new(ip, port)), CONNECT_TIMEOUT).ok()?;
    s.set_write_timeout(Some(CONNECT_TIMEOUT)).ok()?;
    let req = format!(
        "GET / HTTP/1.0\r\nHost: {ip}:{port}\r\nUser-Agent: whosonlan/{}\r\nAccept: text/html\r\nConnection: close\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    );
    s.write_all(req.as_bytes()).ok()?;
    let body = read_capped(&mut s, HTTP_MAX, deadline);
    parse_http(&body)
}

/// Reads whatever a service volunteers right after connecting (SSH, FTP, SMTP, VNC, telnet...).
pub fn banner(ip: Ipv4Addr, port: u16) -> Option<String> {
    let mut s = TcpStream::connect_timeout(&SocketAddr::V4(SocketAddrV4::new(ip, port)), CONNECT_TIMEOUT).ok()?;
    let data = read_capped(&mut s, BANNER_MAX, Instant::now() + BANNER_WAIT);
    clean_banner(&data)
}

fn read_capped(s: &mut TcpStream, max: usize, deadline: Instant) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 2048];
    while out.len() < max {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || s.set_read_timeout(Some(left)).is_err() {
            break;
        }
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(buf.get(..n.min(max - out.len())).unwrap_or_default()),
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    out
}

/// Parses an HTTP response head and the start of its body.
#[must_use]
pub fn parse_http(raw: &[u8]) -> Option<HttpInfo> {
    let text = String::from_utf8_lossy(raw);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .or_else(|| text.split_once("\n\n"))
        .unwrap_or((&text, ""));
    let mut lines = head.lines();
    let status_line = lines.next()?;
    let mut sl = status_line.splitn(3, ' ');
    if !sl.next()?.starts_with("HTTP/") {
        return None;
    }
    let status: u16 = sl.next()?.trim().parse().ok()?;
    let mut info = HttpInfo { status, reason: sanitize(sl.next().unwrap_or(""), 30), ..HttpInfo::default() };
    for line in lines {
        let Some((k, v)) = line.split_once(':') else { continue };
        let v = v.trim();
        match k.trim().to_ascii_lowercase().as_str() {
            "server" => info.server = Some(sanitize(v, 40)).filter(|s| !s.is_empty()),
            "www-authenticate" => info.realm = quoted_param(v, "realm").map(|r| sanitize(&r, 40)),
            "location" => info.location = Some(sanitize(v, 60)).filter(|s| !s.is_empty()),
            _ => {}
        }
    }
    info.title = html_title(body).map(|t| sanitize(&t, 60)).filter(|t| !t.is_empty());
    Some(info)
}

/// `<title>…</title>` with whitespace collapsed; case-insensitive.
fn html_title(body: &str) -> Option<String> {
    let lower = body.to_ascii_lowercase(); // same byte offsets as `body`
    let open = lower.find("<title")?;
    let start = open + lower.get(open..)?.find('>')? + 1;
    let end = start + lower.get(start..)?.find("</title")?;
    let t = body.get(start..end)?;
    Some(t.split_whitespace().collect::<Vec<_>>().join(" "))
}

/// Value of `name="..."` (or unquoted) inside a header such as `Basic realm="x"`.
fn quoted_param(header: &str, name: &str) -> Option<String> {
    let lower = header.to_ascii_lowercase();
    let at = lower.find(&format!("{name}="))? + name.len() + 1;
    let rest = header.get(at..)?;
    let value = match rest.strip_prefix('"') {
        Some(q) => q.split('"').next()?,
        None => rest.split([',', ' ']).next()?,
    };
    Some(value.to_string())
}

fn clean_banner(raw: &[u8]) -> Option<String> {
    // Telnet negotiation (IAC sequences) and other binary noise are dropped by keeping printable
    // ASCII only; the result is a single line.
    let text: String = raw
        .iter()
        .map(|&b| if b == b'\r' || b == b'\n' || b == b'\t' { ' ' } else { char::from(b) })
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .collect();
    let one_line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let s = sanitize(&one_line, 70);
    (s.len() >= 3).then_some(s)
}

/// High-Flying / IGEN (Solarman) module discovery on UDP 48899. Returns a description.
pub fn hf_discovery(ip: Ipv4Addr, bind: Ipv4Addr) -> Option<String> {
    let sock = UdpSocket::bind(SocketAddrV4::new(bind, 0)).ok()?;
    let target = SocketAddrV4::new(ip, HF_PORT);
    for msg in [&b"WIFIKIT-214028-READ"[..], &b"HF-A11ASSISTHREAD"[..]] {
        let _ = sock.send_to(msg, target);
    }
    let deadline = Instant::now() + Duration::from_millis(1200);
    let mut buf = [0u8; 512];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || sock.set_read_timeout(Some(left)).is_err() {
            return None;
        }
        match sock.recv_from(&mut buf) {
            Ok((n, SocketAddr::V4(from))) if *from.ip() == ip && from.port() == HF_PORT => {
                if let Some(d) = buf.get(..n).and_then(parse_hf_reply) {
                    return Some(d);
                }
            }
            Ok(_) => {}
            Err(e) if matches!(e.kind(), ErrorKind::ConnectionReset | ErrorKind::Interrupted) => {}
            Err(_) => return None,
        }
    }
}

/// `ip,mac,serial-or-model`: a 10-digit numeric third field is an IGEN/Solarman logger serial.
#[must_use]
pub fn parse_hf_reply(raw: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(raw).ok()?.trim();
    let mut f = text.splitn(3, ',');
    let (ip, mac, third) = (f.next()?, f.next()?, f.next()?);
    ip.trim().parse::<Ipv4Addr>().ok()?;
    if mac.len() != 12 || !mac.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let third = sanitize(third, 40);
    if third.len() >= 8 && third.chars().all(|c| c.is_ascii_digit()) {
        Some(format!("Solarman/IGEN data logger, serial {third}"))
    } else {
        Some(format!("High-Flying Wi-Fi module \"{third}\""))
    }
}

/// Best-effort guesses from open ports and vendor. `!` marks a security concern.
#[must_use]
pub fn hints(vendor: Option<&str>, random_mac: bool, ports: &[u16], scanned: bool) -> Vec<&'static str> {
    let has = |p: u16| ports.contains(&p);
    let v = vendor.unwrap_or("").to_ascii_lowercase();
    let mut h = Vec::new();
    let mut add = |cond: bool, text: &'static str| {
        if cond && !h.contains(&text) {
            h.push(text);
        }
    };
    add(has(8899) || v.contains("high-flying"), "Wi-Fi serial bridge / solar inverter logger (High-Flying module)");
    add(has(6668) || v.contains("tuya"), "Tuya smart device (plug, bulb, switch...)");
    add(v.contains("broadlink"), "BroadLink IR/RF hub or smart plug");
    add(v.contains("espressif"), "ESP8266/ESP32 board (Tasmota, ESPHome, WLED, Shelly...)");
    add(has(6053), "ESPHome device");
    add(v.contains("raspberry"), "Raspberry Pi");
    add(has(8123), "Home Assistant");
    add(has(1880), "Node-RED");
    add(has(1883) || has(8883), "MQTT broker");
    add(has(554) || has(8554), "IP camera / NVR (RTSP)");
    add(has(8291) || has(8728) || v.contains("routerboard"), "MikroTik RouterOS");
    add(has(9100) || has(631) || has(515), "Printer");
    add(has(8008) || has(8009), "Google Cast device (Chromecast, Nest, Android TV)");
    add(has(1400), "Sonos speaker");
    add(has(3483), "Squeezebox player / Lyrion Music Server");
    add(has(32400), "Plex Media Server");
    add(has(62078), "Apple iPhone / iPad");
    add(has(3389), "Windows PC (Remote Desktop)");
    add(has(502), "Modbus/TCP device (PLC, inverter, energy meter)");
    add(random_mac && (ports.is_empty() || has(62078)), "Phone/tablet/laptop using a private (random) Wi-Fi address");
    add(scanned && ports.is_empty(), "No open TCP ports: client-only device or firewalled");
    add(has(23) || has(2323), "! Telnet open: unencrypted remote login");
    add(has(5555), "! Android ADB open: full remote control without a password");
    add(has(21), "! FTP open: unencrypted file transfer");
    h
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn parses_solarman_style_401() {
        let raw = b"HTTP/1.0 401 Unauthorized\r\nServer: HTTPD\r\nWWW-Authenticate: Basic realm=\"USER LOGIN\"\r\nContent-Type: text/html\r\n\r\n<HTML><HEAD><TITLE>401 Unauthorized</TITLE></HEAD><BODY>x</BODY></HTML>";
        let i = parse_http(raw).expect("parsed");
        assert_eq!(i.status, 401);
        assert_eq!(i.server.as_deref(), Some("HTTPD"));
        assert_eq!(i.realm.as_deref(), Some("USER LOGIN"));
        assert_eq!(i.title.as_deref(), Some("401 Unauthorized"));
        assert_eq!(i.summary(), "401 Unauthorized · \"401 Unauthorized\" · server HTTPD · login \"USER LOGIN\"");
    }

    #[test]
    fn parses_redirect_and_multiline_title() {
        let raw = b"HTTP/1.1 302 Found\nLocation: /login.html\n\n<title>\n  My   Device\n</title>";
        let i = parse_http(raw).expect("parsed");
        assert_eq!(i.status, 302);
        assert_eq!(i.location.as_deref(), Some("/login.html"));
        assert_eq!(i.title.as_deref(), Some("My Device"));
    }

    #[test]
    fn hostile_http_is_neutralised() {
        let raw = b"HTTP/1.1 200 OK\r\nServer: \x1b]8;;http://evil\x07x\r\n\r\n<title>\x1b[2Jpwn\xe2\x80\xae</title>";
        let i = parse_http(raw).expect("parsed");
        assert!(!i.summary().chars().any(char::is_control));
        assert!(!i.summary().contains('\u{202E}'));
        assert_eq!(parse_http(b"garbage"), None);
        assert_eq!(parse_http(b"HTTP/1.1 abc OK\r\n\r\n"), None);
        assert_eq!(parse_http(b""), None);
        for cut in 0..60 {
            let _ = parse_http(&raw[..cut.min(raw.len())]);
        }
    }

    #[test]
    fn realm_variants() {
        assert_eq!(quoted_param("Basic realm=\"a b\"", "realm").as_deref(), Some("a b"));
        assert_eq!(quoted_param("Digest REALM=box, nonce=1", "realm").as_deref(), Some("box"));
        assert_eq!(quoted_param("Bearer", "realm"), None);
    }

    #[test]
    fn banners_are_single_clean_lines() {
        assert_eq!(clean_banner(b"SSH-2.0-OpenSSH_9.2p1 Debian-2\r\n").as_deref(), Some("SSH-2.0-OpenSSH_9.2p1 Debian-2"));
        assert_eq!(clean_banner(b"\xff\xfd\x18\xff\xfd\x20login: ").as_deref(), Some("login:"));
        let hostile = clean_banner(b"\x1b[2J\x1b]0;x\x07ok\x00\x01").expect("printable remainder");
        assert!(!hostile.chars().any(char::is_control), "{hostile:?}");
        assert_eq!(clean_banner(b""), None);
    }

    #[test]
    fn hf_replies() {
        assert_eq!(
            parse_hf_reply(b"192.168.1.60,289C6E0A1B2C,2312345678").as_deref(),
            Some("Solarman/IGEN data logger, serial 2312345678")
        );
        assert_eq!(
            parse_hf_reply(b"10.0.0.9,ACCF23000001,HF-LPB100").as_deref(),
            Some("High-Flying Wi-Fi module \"HF-LPB100\"")
        );
        assert_eq!(parse_hf_reply(b"nope"), None);
        assert_eq!(parse_hf_reply(b"1.2.3.4,zz,abc"), None);
        assert_eq!(parse_hf_reply(b"\xff\xfe"), None);
    }

    #[test]
    fn signature_hints() {
        let h = hints(Some("Shanghai High-Flying"), false, &[80, 8899], true);
        assert!(h[0].contains("solar inverter logger"));
        assert!(hints(None, false, &[23], true).iter().any(|s| s.starts_with('!')));
        assert!(hints(None, true, &[], true).iter().any(|s| s.contains("private")));
        assert_eq!(hints(None, false, &[], false), Vec::<&str>::new());
    }
}
