//! Interactive view: arrow-key selection plus per-device investigation (open ports, service
//! banners, web page titles, vendor discovery, signature hints), open in browser, copy IP, rescan.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::adapter::Iface;
use crate::cidr::Subnet;
use crate::console::{Key, RawMode, window_size};
use crate::ports::{self, Progress};
use crate::scan::{self, Scan};
use crate::table::{Device, Layout, Style, fmt_mac, sanitize};
use crate::{launch, probe};

const QUICK_TIMEOUT: Duration = Duration::from_millis(700);
const FULL_TIMEOUT: Duration = Duration::from_millis(400);
const QUICK_WORKERS: usize = 128;
const FULL_WORKERS: usize = 768;
const MAX_PROBED_PORTS: usize = 40;
const TICK: Duration = Duration::from_millis(120);
const STATUS_TTL: Duration = Duration::from_secs(4);

const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";
const REV: &str = "\x1b[7m";
const CYAN: &str = "\x1b[36m";
const GREEN: &str = "\x1b[32m";
const YELLOW: &str = "\x1b[33m";
const RED: &str = "\x1b[31m";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Ports,
    Probing,
    Done,
    Stopped,
}

/// State shared between the UI and one device's investigation thread.
#[derive(Debug)]
struct Shared {
    progress: Progress,
    stage: Mutex<Stage>,
    notes: Mutex<Vec<(u16, String)>>,
    took: Mutex<Option<Duration>>,
}

#[derive(Debug)]
struct Investigation {
    full: bool,
    total: usize,
    started: Instant,
    shared: Arc<Shared>,
}

impl Investigation {
    fn stage(&self) -> Stage {
        self.shared.stage.lock().map_or(Stage::Stopped, |s| *s)
    }
    fn running(&self) -> bool {
        matches!(self.stage(), Stage::Ports | Stage::Probing)
    }
    fn open(&self) -> Vec<u16> {
        self.shared.progress.open.lock().map(|o| o.clone()).unwrap_or_default()
    }
}

#[derive(Debug)]
struct App {
    iface: Iface,
    subnet: Subnet,
    check_web: bool,
    /// The scan the table follows; it keeps filling in while the view is open.
    scan: Arc<Scan>,
    /// `Scan::version` the table was last refreshed at.
    seen: usize,
    /// Device count before a rescan started, for the "was N" message when it ends.
    rescan_from: Option<usize>,
    devices: Vec<Device>,
    sel: usize,
    top: usize,
    inv: HashMap<Ipv4Addr, Investigation>,
    status: Option<(String, Instant)>,
}

/// Runs the interactive view until the user quits; returns the latest device list.
pub fn run(iface: Iface, subnet: Subnet, check_web: bool, scan: Arc<Scan>) -> io::Result<Vec<Device>> {
    let raw = RawMode::enter().ok_or_else(|| io::Error::other("this console does not support interactive mode"))?;
    let mut app = App {
        iface,
        subnet,
        check_web,
        scan,
        seen: usize::MAX,
        rescan_from: None,
        devices: Vec::new(),
        sel: 0,
        top: 0,
        inv: HashMap::new(),
        status: None,
    };
    let mut dirty = true;
    loop {
        app.poll();
        if dirty || app.busy() {
            app.draw()?;
        }
        dirty = false;
        if let Some(key) = raw.read_key(TICK) {
            if !app.handle(key) {
                break;
            }
            dirty = true;
        }
    }
    for i in app.inv.values() {
        i.shared.progress.cancel.store(true, Ordering::Relaxed);
    }
    app.scan.cancel();
    drop(raw);
    Ok(app.scan.devices())
}

impl App {
    fn selected(&self) -> Option<&Device> {
        self.devices.get(self.sel)
    }

    fn busy(&self) -> bool {
        !self.scan.finished() || self.status.is_some() || self.inv.values().any(Investigation::running)
    }

    fn say(&mut self, msg: impl Into<String>) {
        self.status = Some((msg.into(), Instant::now()));
    }

    /// Returns false to quit.
    fn handle(&mut self, key: Key) -> bool {
        let last = self.devices.len().saturating_sub(1);
        let page = window_size().1 / 3;
        match key {
            Key::Up | Key::Char('k') => self.sel = self.sel.saturating_sub(1),
            Key::Down | Key::Char('j') => self.sel = (self.sel + 1).min(last),
            Key::PageUp => self.sel = self.sel.saturating_sub(page.max(1)),
            Key::PageDown => self.sel = (self.sel + page.max(1)).min(last),
            Key::Home => self.sel = 0,
            Key::End => self.sel = last,
            Key::Tab | Key::Char('i' | 'I' | 'p' | 'P') => self.investigate(false),
            Key::Char('f' | 'F') => self.investigate(true),
            Key::Enter | Key::Char('o' | 'O') => self.open_web(),
            Key::Char('c' | 'C') => self.copy_ip(),
            Key::Char('r' | 'R') => self.start_rescan(),
            Key::Esc => {
                if let Some(i) = self.selected().and_then(|d| self.inv.get(&d.ip)).filter(|i| i.running()) {
                    i.shared.progress.cancel.store(true, Ordering::Relaxed);
                    self.say("Stopping...");
                } else {
                    return false;
                }
            }
            Key::Char('q' | 'Q') | Key::CtrlC => return false,
            Key::Char(_) | Key::Resize => {}
        }
        true
    }

    fn investigate(&mut self, full: bool) {
        let Some(d) = self.selected() else { return };
        let ip = d.ip;
        if let Some(i) = self.inv.get(&ip)
            && i.running()
        {
            self.say("Already investigating this device (Esc to stop)");
            return;
        }
        let high_flying = d.vendor.is_some_and(|v| v.to_ascii_lowercase().contains("high-flying"));
        let list = if full { ports::full_list() } else { ports::quick_list() };
        let shared = Arc::new(Shared {
            progress: Progress::default(),
            stage: Mutex::new(Stage::Ports),
            notes: Mutex::new(Vec::new()),
            took: Mutex::new(None),
        });
        let inv = Investigation { full, total: list.len(), started: Instant::now(), shared: Arc::clone(&shared) };
        let bind = self.iface.ip;
        let spawned = thread::Builder::new().stack_size(256 * 1024).spawn(move || {
            investigate_device(ip, bind, &list, full, high_flying, &shared);
        });
        match spawned {
            Ok(_) => {
                self.inv.insert(ip, inv);
            }
            Err(e) => self.say(format!("Could not start the investigation: {e}")),
        }
    }

    fn open_web(&mut self) {
        let Some(d) = self.selected() else { return };
        let ip = d.ip;
        let investigated = self.inv.get(&ip).map(Investigation::open).unwrap_or_default();
        let candidates = d.web.iter().chain(investigated.iter());
        let target = candidates
            .clone()
            .find(|p| ports::HTTP.contains(p))
            .map(|p| (*p, false))
            .or_else(|| candidates.clone().find(|p| ports::TLS.contains(p)).map(|p| (*p, true)));
        match target {
            Some((port, tls)) => match launch::open_web(ip, port, tls) {
                Ok(()) => self.say(format!("Opened {}", launch::web_url(ip, port, tls))),
                Err(e) => self.say(format!("Could not open the browser: {e}")),
            },
            None => self.say("No web page found on this device (Tab investigates more ports)"),
        }
    }

    fn copy_ip(&mut self) {
        let Some(ip) = self.selected().map(|d| d.ip) else { return };
        match launch::copy_ip(ip) {
            Ok(()) => self.say(format!("Copied {ip} to the clipboard")),
            Err(e) => self.say(format!("Copy failed: {e}")),
        }
    }

    fn start_rescan(&mut self) {
        if !self.scan.finished() {
            self.say("A scan is already running");
            return;
        }
        match scan::start(&self.iface, self.subnet, self.check_web) {
            Ok(next) => {
                self.rescan_from = Some(self.devices.len());
                self.scan = next;
            }
            Err(e) => self.say(format!("Could not start the rescan: {e}")),
        }
    }

    fn poll(&mut self) {
        let version = self.scan.version();
        if version != self.seen {
            self.seen = version;
            let keep = self.selected().map(|d| d.ip);
            self.devices = self.scan.devices();
            // Devices arrive in any order and the list is sorted by IP: keep the cursor on the
            // same device rather than on the same row.
            self.sel = keep
                .and_then(|ip| self.devices.iter().position(|d| d.ip == ip))
                .unwrap_or(self.sel)
                .min(self.devices.len().saturating_sub(1));
            if self.scan.finished()
                && let Some(before) = self.rescan_from.take()
            {
                self.say(format!("Rescan done: {} devices (was {before})", self.devices.len()));
            }
        }
        if self.status.as_ref().is_some_and(|(_, at)| at.elapsed() > STATUS_TTL) {
            self.status = None;
        }
    }

    fn draw(&mut self) -> io::Result<()> {
        let (cols, rows) = window_size();
        let style = Style { color: true };
        let plain = Style { color: false };
        let layout = Layout::new(&self.devices);
        let detail = self.detail_lines();
        let detail_h = detail.len().min(rows / 2);
        let table_h = rows.saturating_sub(3 + detail_h + 1).max(1);
        if self.sel < self.top {
            self.top = self.sel;
        }
        if self.sel >= self.top + table_h {
            self.top = self.sel + 1 - table_h;
        }

        let mut lines: Vec<String> = Vec::with_capacity(rows);
        lines.push(self.title_line());
        lines.push(format!("  {}", layout.header(style)));
        for i in 0..table_h {
            let idx = self.top + i;
            lines.push(match self.devices.get(idx) {
                Some(d) if idx == self.sel => {
                    let text = format!("> {}", layout.row(d, plain));
                    let pad = cols.saturating_sub(text.chars().count() + 1);
                    format!("{REV}{BOLD}{text}{}{RESET}", " ".repeat(pad))
                }
                Some(d) => format!("  {}", layout.row(d, style)),
                None => String::new(),
            });
        }
        lines.push(format!("{DIM}{}{RESET}", "─".repeat(cols.saturating_sub(1))));
        lines.extend(detail.into_iter().take(detail_h));
        while lines.len() + 1 < rows {
            lines.push(String::new());
        }
        lines.push(format!(
            "{DIM}↑↓ select  Tab investigate  F full port scan  Enter open web  C copy IP  R rescan  Esc stop/quit  Q quit{RESET}"
        ));

        let mut frame = String::with_capacity(rows * (cols + 16));
        for (i, l) in lines.iter().take(rows).enumerate() {
            let _ = write!(frame, "\x1b[{};1H{l}{RESET}\x1b[K", i + 1);
        }
        let mut out = io::stdout().lock();
        out.write_all(frame.as_bytes())?;
        out.flush()
    }

    fn title_line(&self) -> String {
        let mut s = format!(
            "{BOLD} whosonlan{RESET}  {} on {} · {} devices · {:.1} s",
            self.subnet,
            sanitize(&self.iface.name, 30),
            self.devices.len(),
            self.scan.elapsed().as_secs_f32()
        );
        if !self.scan.finished() {
            let (d, t) = self.scan.arp_progress();
            if d < t {
                let _ = write!(s, "   {YELLOW}scanning: ARP {d}/{t}{RESET}");
            } else {
                let _ = write!(s, "   {YELLOW}scanning: names and web ports...{RESET}");
            }
        } else if let Some((msg, _)) = &self.status {
            let _ = write!(s, "   {GREEN}{msg}{RESET}");
        }
        s
    }

    fn detail_lines(&self) -> Vec<String> {
        let Some(d) = self.selected() else {
            return vec![format!(" {DIM}Looking for devices...{RESET}")];
        };
        let mut out = Vec::new();
        let name = d.name.as_deref().map_or_else(|| "(no name)".into(), |n| sanitize(n, 40));
        let vendor = match (d.vendor, d.random_mac) {
            (Some(v), _) => sanitize(v, 40),
            (None, true) => "private/random MAC".into(),
            (None, false) => "unknown vendor".into(),
        };
        out.push(format!(
            " {CYAN}{BOLD}{}{RESET}  {BOLD}{name}{RESET}  {}  {YELLOW}{vendor}{RESET}",
            d.ip,
            d.mac.map_or_else(|| "-".into(), fmt_mac)
        ));

        let inv = self.inv.get(&d.ip);
        let open = inv.map(Investigation::open).unwrap_or_default();
        match inv {
            None => out.push(format!(
                " {DIM}Tab: scan {} common ports, read banners and web titles · F: full 1-65535 scan{RESET}",
                ports::COMMON.len()
            )),
            Some(i) => {
                let kind = if i.full { "full" } else { "quick" };
                let done = i.shared.progress.done.load(Ordering::Relaxed);
                let secs = i.started.elapsed().as_secs_f32();
                out.push(match i.stage() {
                    Stage::Ports => format!(
                        " {YELLOW}Scanning {kind} {done}/{} ports ({}%) · {secs:.0} s · Esc to stop{RESET}",
                        i.total,
                        done * 100 / i.total.max(1)
                    ),
                    Stage::Probing => format!(" {YELLOW}Reading banners and web pages of {} open ports...{RESET}", open.len()),
                    Stage::Done => {
                        let took = i.shared.took.lock().ok().and_then(|t| *t).map_or(secs, |t| t.as_secs_f32());
                        format!(" {DIM}{kind} scan of {} ports done in {took:.1} s{RESET}", i.total)
                    }
                    Stage::Stopped => format!(" {DIM}{kind} scan stopped after {done}/{} ports{RESET}", i.total),
                });
                if open.is_empty() {
                    if !i.running() {
                        out.push(" Open TCP ports: none found".into());
                    }
                } else {
                    let list: Vec<String> = open
                        .iter()
                        .map(|p| match ports::service(*p) {
                            "" => format!("{GREEN}{p}{RESET}"),
                            s => format!("{GREEN}{p}{RESET} {s}"),
                        })
                        .collect();
                    out.push(format!(" Open TCP ports: {}", list.join(" · ")));
                }
                if let Ok(notes) = i.shared.notes.lock() {
                    for (port, text) in notes.iter() {
                        let label = if *port == 48899 { "48899/udp".to_string() } else { format!("{port}/tcp") };
                        out.push(format!("   {CYAN}{label:>9}{RESET}  {text}"));
                    }
                }
            }
        }
        let scanned = inv.is_some_and(|i| i.stage() == Stage::Done);
        for h in probe::hints(d.vendor, d.random_mac, &open, scanned) {
            out.push(match h.strip_prefix("! ") {
                Some(warn) => format!(" {RED}{BOLD}⚠ {warn}{RESET}"),
                None => format!(" {DIM}Likely:{RESET} {h}"),
            });
        }
        out
    }
}

/// Worker: port scan, then identify each open service, then vendor-specific discovery.
fn investigate_device(ip: Ipv4Addr, bind: Ipv4Addr, list: &[u16], full: bool, high_flying: bool, shared: &Shared) {
    let started = Instant::now();
    let (timeout, workers) = if full { (FULL_TIMEOUT, FULL_WORKERS) } else { (QUICK_TIMEOUT, QUICK_WORKERS) };
    let workers = workers.min(crate::limits::socket_budget());
    ports::scan(ip, list, timeout, workers, &shared.progress);
    let set_stage = |s: Stage| {
        if let Ok(mut g) = shared.stage.lock() {
            *g = s;
        }
    };
    if shared.progress.cancel.load(Ordering::Relaxed) {
        set_stage(Stage::Stopped);
        return;
    }
    set_stage(Stage::Probing);
    let open: Vec<u16> = shared.progress.open.lock().map(|o| o.clone()).unwrap_or_default();

    let mut notes: Vec<(u16, String)> = thread::scope(|s| {
        let jobs: Vec<_> = open
            .iter()
            .copied()
            .take(MAX_PROBED_PORTS)
            .map(|p| {
                let h = thread::Builder::new().stack_size(128 * 1024).spawn_scoped(s, move || identify(ip, p));
                (p, h)
            })
            .collect();
        jobs.into_iter()
            .filter_map(|(p, h)| h.ok()?.join().ok().flatten().map(|t| (p, t)))
            .collect()
    });
    if (high_flying || open.contains(&8899))
        && let Some(desc) = probe::hf_discovery(ip, bind)
    {
        notes.push((48899, desc));
    }
    notes.sort_by_key(|(p, _)| *p);
    if let Ok(mut n) = shared.notes.lock() {
        *n = notes;
    }
    if let Ok(mut t) = shared.took.lock() {
        *t = Some(started.elapsed());
    }
    set_stage(Stage::Done);
}

fn identify(ip: Ipv4Addr, port: u16) -> Option<String> {
    if ports::TLS.contains(&port) {
        return Some("TLS service (encrypted; not inspected)".into());
    }
    if ports::HTTP.contains(&port) {
        return probe::http(ip, port).map(|i| format!("web: {}", i.summary())).or_else(|| probe::banner(ip, port));
    }
    probe::banner(ip, port).or_else(|| probe::http(ip, port).map(|i| format!("web: {}", i.summary())))
}
