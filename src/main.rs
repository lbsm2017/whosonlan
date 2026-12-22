//! whosonlan — find the devices on your LAN (IP, hostname, MAC, vendor, web UI) in a few seconds,
//! then investigate any of them interactively (open ports, banners, web titles, vendor probes).
//!
//! No admin rights, no drivers: discovery uses the OS ARP resolver, names come from mDNS,
//! reverse DNS and `NetBIOS`. Nothing leaves the local subnet and nothing is written to disk.

#[cfg(not(any(windows, target_os = "macos")))]
compile_error!("whosonlan supports Windows and macOS");

mod adapter;
mod arp;
mod cidr;
mod console;
mod launch;
mod names;
mod oui;
mod ports;
mod probe;
#[cfg(any(target_os = "macos", test))]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))] // only its tests run elsewhere
mod route;
mod scan;
mod table;
mod tui;
mod web;

use std::fmt::Write as _;
use std::io::{self, IsTerminal, Write};
use std::process::ExitCode;

use cidr::{AUTO_MIN_PREFIX, HARD_MIN_PREFIX, Subnet};
use table::Style;

const USAGE: &str = "\
whosonlan - list and investigate the devices on your local network

USAGE:
    whosonlan [OPTIONS]

OPTIONS:
    -s, --subnet <CIDR>   Scan this on-link subnet, e.g. 192.168.1.0/24 (largest: /20)
    -i, --iface <NAME>    Use this network adapter (name or part of it, e.g. \"Wi-Fi\" or \"en0\")
    -l, --list            Print the table and exit (no interactive view)
        --no-web          Skip the web port check (80/443/8080)
        --no-color        Plain output (also honours the NO_COLOR variable)
    -h, --help            Show this help
    -V, --version         Show the version

INTERACTIVE KEYS:
    Up/Down  select        Tab  investigate (ports, banners, web titles)
    F        full 1-65535 port scan       Enter  open web page
    C        copy IP       R    rescan    Esc  stop scan / quit    Q  quit";

#[derive(Debug)]
struct Opts {
    subnet: Option<Subnet>,
    iface: Option<String>,
    list: bool,
    web: bool,
    color: bool,
}

/// What `run` did, so `main` knows whether to keep a double-clicked window open.
enum Outcome {
    Printed,
    Interactive,
    Nothing,
}

fn main() -> ExitCode {
    let pause = console::owns_console();
    let (code, wait) = match run() {
        Ok(Outcome::Printed) => (ExitCode::SUCCESS, pause),
        Ok(Outcome::Interactive | Outcome::Nothing) => (ExitCode::SUCCESS, false),
        Err(e) => {
            eprintln!("error: {e}");
            (ExitCode::FAILURE, pause)
        }
    };
    if wait {
        eprint!("\nPress Enter to close...");
        let _ = io::stderr().flush();
        let _ = io::stdin().read_line(&mut String::new());
    }
    code
}

fn parse_args() -> Result<Option<Opts>, lexopt::Error> {
    use lexopt::prelude::*;
    let mut o = Opts { subnet: None, iface: None, list: false, web: true, color: true };
    let mut p = lexopt::Parser::from_env();
    while let Some(arg) = p.next()? {
        match arg {
            Short('s') | Long("subnet") => o.subnet = Some(p.value()?.parse()?),
            Short('i') | Long("iface") => {
                let v: String = p.value()?.string()?;
                if v.is_empty() || v.len() > 128 {
                    return Err("--iface expects an adapter name (1-128 characters)".into());
                }
                o.iface = Some(v);
            }
            Short('l') | Long("list") => o.list = true,
            Long("no-web") => o.web = false,
            Long("no-color") => o.color = false,
            Short('h') | Long("help") => {
                println!("{USAGE}");
                return Ok(None);
            }
            Short('V') | Long("version") => {
                println!("whosonlan {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            _ => return Err(arg.unexpected()),
        }
    }
    Ok(Some(o))
}

fn run() -> Result<Outcome, String> {
    let Some(opts) = parse_args().map_err(|e| format!("{e}\n\n{USAGE}"))? else {
        return Ok(Outcome::Nothing);
    };
    limits::raise();
    let vt = console::enable_vt();
    let tty = io::stdout().is_terminal() && io::stdin().is_terminal();
    let color = opts.color && vt && io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    let interactive = !opts.list && tty && vt && color;
    let live = io::stderr().is_terminal();

    let ifaces = adapter::list()?;
    let iface = adapter::pick(&ifaces, opts.iface.as_deref())
        .ok_or_else(|| no_iface(&ifaces, opts.iface.as_deref()))?;
    let (subnet, note) = choose_subnet(iface, opts.subnet)?;
    if let Some(n) = note {
        eprintln!("note: {n}");
    }
    eprintln!(
        "Scanning {subnet} ({} hosts) on {} ({}) ...",
        subnet.host_count(),
        table::sanitize(&iface.name, 40),
        iface.ip
    );

    let scan = scan::start(iface, subnet, opts.web).map_err(|e| format!("cannot start the scan: {e}"))?;

    if interactive {
        // Devices appear in the view as they are found; the sweep finishes in the background.
        match tui::run(iface.clone(), subnet, opts.web, std::sync::Arc::clone(&scan)) {
            Ok(devices) => {
                // Leave the final table in the scrollback for reference.
                print!("{}", table::render(&devices, Style { color }));
                let _ = io::stdout().flush();
                return Ok(Outcome::Interactive);
            }
            Err(e) => eprintln!("note: {e}; printing the table instead"),
        }
    }

    scan.wait(&|s| {
        if live {
            let (done, total) = s.arp_progress();
            if done < total {
                eprint!("\r  ARP sweep {done}/{total} · {} found   ", s.count());
            } else {
                eprint!("\r  {} found, finishing names and web ports...   ", s.count());
            }
            let _ = io::stderr().flush();
        }
    });
    if live {
        eprint!("\r{:60}\r", "");
    }
    let devices = scan.devices();
    print!("{}", table::render(&devices, Style { color }));
    let _ = io::stdout().flush();
    eprintln!("\n{} devices in {:.1} s", devices.len(), scan.elapsed().as_secs_f32());
    Ok(Outcome::Printed)
}

/// Decides what to scan. ARP only works on the local link, so an explicit subnet must lie inside
/// the adapter's own network; large networks are narrowed to the local /24 unless asked otherwise.
fn choose_subnet(iface: &adapter::Iface, wanted: Option<Subnet>) -> Result<(Subnet, Option<String>), String> {
    if let Some(req) = wanted {
        if req.prefix() < HARD_MIN_PREFIX {
            return Err(format!("{req} is too large; the largest scan is a /{HARD_MIN_PREFIX} (4094 hosts)"));
        }
        if !iface.subnet.covers(req) {
            return Err(format!(
                "{req} is not on the local link of '{}' ({}); ARP can only reach on-link addresses",
                table::sanitize(&iface.name, 40),
                iface.subnet
            ));
        }
        return Ok((req, None));
    }
    if iface.subnet.prefix() >= AUTO_MIN_PREFIX {
        return Ok((iface.subnet, None));
    }
    let local = Subnet::containing(iface.ip, 24).ok_or("invalid interface address")?;
    Ok((
        local,
        Some(format!(
            "{} is large; scanning {local} only (use --subnet, up to /{HARD_MIN_PREFIX})",
            iface.subnet
        )),
    ))
}

fn no_iface(ifaces: &[adapter::Iface], wanted: Option<&str>) -> String {
    let mut msg = match wanted {
        Some(w) => format!("no active IPv4 adapter matches '{}'", table::sanitize(w, 40)),
        None => "no active IPv4 adapter with a default gateway was found".to_string(),
    };
    if ifaces.is_empty() {
        msg.push_str(" (no adapters are up)");
    } else {
        msg.push_str(". Available:");
        for i in ifaces {
            let _ = write!(msg, "\n  {}  {}  {}", table::sanitize(&i.name, 40), i.ip, i.subnet);
        }
    }
    msg
}

/// Open-socket budget. Windows has no small per-process limit; macOS starts processes with a soft
/// limit of 256 open files, which a full port scan (hundreds of concurrent connects) would exceed,
/// so the soft limit is raised to the hard limit (no privileges needed) and scans stay within it.
pub mod limits {
    /// Sockets kept free for everything else running at the same time (names, web checks, UI).
    #[cfg(target_os = "macos")]
    const RESERVE: usize = 192;

    #[cfg(windows)]
    pub fn raise() {}

    #[cfg(windows)]
    #[must_use]
    pub fn socket_budget() -> usize {
        usize::MAX
    }

    #[cfg(target_os = "macos")]
    #[allow(unsafe_code)]
    pub fn raise() {
        let mut r = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: valid out-pointer to one rlimit.
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut r) } != 0 {
            return;
        }
        // macOS rejects RLIM_INFINITY for open files; OPEN_MAX (10240) is the usable ceiling.
        let want = r.rlim_max.min(10_240);
        if want > r.rlim_cur {
            r.rlim_cur = want;
            // SAFETY: valid pointer to an initialised rlimit; failure leaves the old limit.
            let _ = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const r) };
        }
    }

    #[cfg(target_os = "macos")]
    #[allow(unsafe_code)]
    #[must_use]
    pub fn socket_budget() -> usize {
        let mut r = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: valid out-pointer to one rlimit.
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut r) } != 0 {
            return 32;
        }
        usize::try_from(r.rlim_cur).unwrap_or(usize::MAX).saturating_sub(RESERVE).max(32)
    }
}
