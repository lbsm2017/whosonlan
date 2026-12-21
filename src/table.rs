//! Result table rendering. Every remote-supplied string passes through `sanitize` first, so a
//! device cannot inject terminal escape sequences, fake rows, or spoofed hyperlinks.

use std::fmt::Write as _;
use std::net::Ipv4Addr;

use crate::arp::Mac;
use crate::web;

const NAME_MAX: usize = 32;
const VENDOR_MAX: usize = 22;

#[derive(Debug, Clone)]
pub struct Device {
    pub ip: Ipv4Addr,
    pub mac: Option<Mac>,
    pub name: Option<String>,
    pub vendor: Option<&'static str>,
    pub random_mac: bool,
    pub web: Vec<u16>,
    pub tag: Option<&'static str>,
}

#[derive(Debug, Clone, Copy)]
pub struct Style {
    pub color: bool,
}

const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";
const CYAN: &str = "\x1b[36m";
const GREEN: &str = "\x1b[32m";
const YELLOW: &str = "\x1b[33m";

/// A cell: the visible text (used for width) and the decorated text (what is printed).
struct Cell {
    plain: String,
    shown: String,
}

impl Cell {
    fn new(plain: String, style: Style, sgr: &str) -> Self {
        let shown = if style.color && !sgr.is_empty() && !plain.is_empty() {
            format!("{sgr}{plain}{RESET}")
        } else {
            plain.clone()
        };
        Self { plain, shown }
    }
}

const HEADER: [&str; 5] = ["IP", "HOSTNAME", "MAC", "VENDOR", "WEB"];

/// Column widths shared by the header and every row (computed from the visible text).
#[derive(Debug, Clone, Copy)]
pub struct Layout {
    widths: [usize; 5],
}

impl Layout {
    #[must_use]
    pub fn new(devices: &[Device]) -> Self {
        let plain = Style { color: false };
        let mut widths = HEADER.map(str::len);
        for d in devices {
            for (w, c) in widths.iter_mut().zip(row(d, plain)) {
                *w = (*w).max(c.plain.chars().count());
            }
        }
        Self { widths }
    }

    #[must_use]
    pub fn header(&self, style: Style) -> String {
        let cells = HEADER.map(|h| Cell::new(h.to_string(), style, BOLD));
        self.line(&cells)
    }

    /// One device row, without a trailing newline.
    #[must_use]
    pub fn row(&self, d: &Device, style: Style) -> String {
        self.line(&row(d, style))
    }

    fn line(&self, cells: &[Cell; 5]) -> String {
        let mut out = String::new();
        for (i, (c, w)) in cells.iter().zip(&self.widths).enumerate() {
            out.push_str(&c.shown);
            if i + 1 < cells.len() {
                let pad = w.saturating_sub(c.plain.chars().count()) + 2;
                out.extend(std::iter::repeat_n(' ', pad));
            }
        }
        out
    }
}

#[must_use]
pub fn render(devices: &[Device], style: Style) -> String {
    let layout = Layout::new(devices);
    let mut out = layout.header(style);
    out.push('\n');
    for d in devices {
        out.push_str(&layout.row(d, style));
        out.push('\n');
    }
    out
}

fn row(d: &Device, style: Style) -> [Cell; 5] {
    // IP: clickable (OSC 8) when a web port is open. The URL is built from our own Ipv4Addr.
    let mut ip = Cell::new(d.ip.to_string(), style, CYAN);
    if style.color
        && let Some(url) = web::url(d.ip, &d.web)
    {
        ip.shown = format!("\x1b]8;;{url}\x1b\\{}\x1b]8;;\x1b\\", ip.shown);
    }

    let mut name_plain = d.name.as_deref().map(|n| sanitize(n, NAME_MAX)).unwrap_or_default();
    let mut name = Cell::new(name_plain.clone(), style, BOLD);
    if let Some(tag) = d.tag {
        let t = format!("({tag})");
        if name_plain.is_empty() {
            name_plain.clone_from(&t);
            name = Cell::new(t, style, DIM);
        } else {
            name_plain = format!("{name_plain} {t}");
            let tag_shown = if style.color { format!("{DIM}{t}{RESET}") } else { t };
            name = Cell { shown: format!("{} {tag_shown}", name.shown), plain: name_plain.clone() };
        }
    }
    if name_plain.is_empty() {
        name = Cell::new("-".into(), style, DIM);
    }

    let mac = Cell::new(d.mac.map_or_else(|| "-".into(), fmt_mac), style, "");
    let vendor = match (d.vendor, d.random_mac) {
        (Some(v), _) => Cell::new(sanitize(v, VENDOR_MAX), style, YELLOW),
        (None, true) => Cell::new("random MAC".into(), style, DIM),
        (None, false) => Cell::new("-".into(), style, DIM),
    };
    let web = Cell::new(web::label(&d.web), style, GREEN);
    [ip, name, mac, vendor, web]
}

#[must_use]
pub fn fmt_mac(m: Mac) -> String {
    let mut s = String::with_capacity(17);
    for (i, b) in m.iter().enumerate() {
        if i > 0 {
            s.push(':');
        }
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Makes untrusted text safe to print: removes control characters (C0, DEL, C1 — this kills every
/// ESC/CSI/OSC sequence), bidi overrides and zero-width characters, then caps the length.
#[must_use]
pub fn sanitize(s: &str, max: usize) -> String {
    let clean: String = s.chars().filter(|c| !c.is_control() && !is_invisible(*c)).collect();
    let clean = clean.trim();
    if clean.chars().count() <= max {
        return clean.to_string();
    }
    let mut t: String = clean.chars().take(max.saturating_sub(1)).collect();
    t.push('…');
    t
}

fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{180E}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}'
    )
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn dev(name: &str) -> Device {
        Device {
            ip: Ipv4Addr::new(192, 168, 1, 77),
            mac: Some([0x24, 0x0a, 0xc4, 0xa1, 0xb2, 0xc3]),
            name: Some(name.into()),
            vendor: Some("Espressif"),
            random_mac: false,
            web: vec![80],
            tag: None,
        }
    }

    #[test]
    fn escape_sequences_are_neutralised() {
        for evil in [
            "\x1b]8;;http://evil.example/\x07click\x1b]8;;\x07",
            "\x1b[2J\x1b[Hfake row",
            "a\u{9b}31mb",
            "esp\r\n192.168.1.1  router",
            "abc\u{202E}gpj.exe",
            "zero\u{200B}width",
        ] {
            let s = sanitize(evil, 64);
            assert!(!s.chars().any(char::is_control), "{s:?}");
            assert!(!s.chars().any(is_invisible), "{s:?}");
        }
        let plain = render(&[dev("\x1b]8;;http://evil/\x07x")], Style { color: false });
        assert!(!plain.contains('\x1b'));
        assert!(!plain.contains("evil/\x07"));
    }

    #[test]
    fn long_names_are_truncated() {
        let s = sanitize(&"a".repeat(500), NAME_MAX);
        assert_eq!(s.chars().count(), NAME_MAX);
        assert!(s.ends_with('…'));
    }

    #[test]
    fn plain_table_layout() {
        let out = render(&[dev("esp32-a1b2c3")], Style { color: false });
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("IP"));
        assert!(lines[1].contains("192.168.1.77"));
        assert!(lines[1].contains("esp32-a1b2c3"));
        assert!(lines[1].contains("24:0a:c4:a1:b2:c3"));
        assert!(lines[1].contains("Espressif"));
        assert!(lines[1].ends_with("http"));
        // Columns line up: hostname starts at the same offset in header and row.
        assert_eq!(lines[0].find("HOSTNAME"), lines[1].find("esp32"));
    }

    #[test]
    fn colour_link_uses_own_ip_only() {
        let out = render(&[dev("x")], Style { color: true });
        assert!(out.contains("\x1b]8;;http://192.168.1.77/\x1b\\"));
    }
}
