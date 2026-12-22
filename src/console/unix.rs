//! Unix terminal (macOS): `termios` raw mode, `poll` for timed key reads, `TIOCGWINSZ` for size.
#![allow(unsafe_code)]

use std::cell::{Cell, RefCell};
use std::time::Duration;

use super::{Key, enter_screen, leave_screen, parse_key};

const STDIN: libc::c_int = 0;
const STDOUT: libc::c_int = 1;
/// How long a lone ESC may wait for the rest of an escape sequence before it counts as Esc.
const ESC_WAIT: Duration = Duration::from_millis(30);
/// Unparsed input never grows past this (a key is at most a few bytes).
const MAX_PENDING: usize = 64;

/// Terminals on macOS interpret ANSI/VT sequences natively.
pub fn enable_vt() -> bool {
    true
}

/// A terminal window opened just for us closes on its own terms; never pause on exit.
pub fn owns_console() -> bool {
    false
}

/// Visible window size in (columns, rows).
pub fn window_size() -> (usize, usize) {
    let fallback = (100, 30);
    let mut ws = libc::winsize { ws_row: 0, ws_col: 0, ws_xpixel: 0, ws_ypixel: 0 };
    // SAFETY: TIOCGWINSZ writes one `winsize` through a valid pointer; fails cleanly on non-ttys.
    if unsafe { libc::ioctl(STDOUT, libc::TIOCGWINSZ, &raw mut ws) } != 0 {
        return fallback;
    }
    match (usize::from(ws.ws_col), usize::from(ws.ws_row)) {
        (w, h) if w >= 20 && h >= 8 => (w, h),
        _ => fallback,
    }
}

/// Raw keyboard + alternate screen. Restores everything on drop.
#[derive(Debug)]
pub struct RawMode {
    old: libc::termios,
    pending: RefCell<Vec<u8>>,
    size: Cell<(usize, usize)>,
}

impl RawMode {
    /// No line editing, no echo, and Ctrl+C / Ctrl+Z delivered as bytes (handled as keys) so the
    /// terminal is always restored by `Drop`. Output processing stays on.
    pub fn enter() -> Option<Self> {
        // SAFETY: termios is plain data; tcgetattr fills it through a valid pointer.
        let mut old: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: valid fd and out-pointer; fails cleanly when stdin is not a terminal.
        if unsafe { libc::tcgetattr(STDIN, &raw mut old) } != 0 {
            return None;
        }
        let mut raw = old;
        raw.c_lflag &= !(libc::ICANON | libc::ECHO | libc::ISIG | libc::IEXTEN);
        raw.c_iflag &= !(libc::IXON | libc::ICRNL);
        raw.c_cc[libc::VMIN] = 0;
        raw.c_cc[libc::VTIME] = 0;
        // SAFETY: valid fd and a fully initialised termios.
        if unsafe { libc::tcsetattr(STDIN, libc::TCSAFLUSH, &raw const raw) } != 0 {
            return None;
        }
        enter_screen();
        Some(Self { old, pending: RefCell::new(Vec::new()), size: Cell::new(window_size()) })
    }

    /// Waits up to `timeout` for a key; reports a window resize as `Key::Resize`.
    pub fn read_key(&self, timeout: Duration) -> Option<Key> {
        let size = window_size();
        if size != self.size.replace(size) {
            return Some(Key::Resize);
        }
        if let Some(key) = self.take_key() {
            return Some(key);
        }
        if !wait_readable(timeout) {
            return None;
        }
        self.fill();
        if self.pending.borrow().as_slice() == b"\x1b" {
            // Lone ESC: the Esc key, unless the rest of a sequence arrives right behind it.
            if wait_readable(ESC_WAIT) {
                self.fill();
            } else {
                self.pending.borrow_mut().clear();
                return Some(Key::Esc);
            }
        }
        self.take_key()
    }

    /// Reads whatever input is available into the pending buffer.
    fn fill(&self) {
        let mut buf = [0u8; 32];
        // SAFETY: `buf` is writable for its length; VMIN=0 makes read return immediately.
        let n = unsafe { libc::read(STDIN, buf.as_mut_ptr().cast(), buf.len()) };
        if let Ok(n) = usize::try_from(n) {
            let mut p = self.pending.borrow_mut();
            p.extend_from_slice(buf.get(..n).unwrap_or_default());
            if p.len() > MAX_PENDING {
                p.clear(); // a flood of input: drop it rather than lag behind
            }
        }
    }

    /// Decodes and removes complete keys from the pending buffer; returns the first one we use.
    fn take_key(&self) -> Option<Key> {
        let mut p = self.pending.borrow_mut();
        while let Some((used, key)) = parse_key(&p) {
            let used = used.min(p.len());
            p.drain(..used);
            if key.is_some() {
                return key;
            }
        }
        None
    }
}

fn wait_readable(timeout: Duration) -> bool {
    let mut fds = libc::pollfd { fd: STDIN, events: libc::POLLIN, revents: 0 };
    let ms = libc::c_int::try_from(timeout.as_millis()).unwrap_or(libc::c_int::MAX);
    // SAFETY: one valid pollfd, count 1.
    unsafe { libc::poll(&raw mut fds, 1, ms) > 0 && fds.revents & libc::POLLIN != 0 }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        leave_screen();
        // SAFETY: restores the attributes saved in `enter`.
        let _ = unsafe { libc::tcsetattr(STDIN, libc::TCSAFLUSH, &raw const self.old) };
    }
}
