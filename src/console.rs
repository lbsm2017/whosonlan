//! Terminal handling: colour support, window size, and a raw keyboard mode with the alternate
//! screen for the interactive view.
//!
//! Each platform provides `enable_vt()`, `owns_console()`, `window_size()` and `RawMode`
//! (`enter()`, `read_key(timeout)`, restoring the terminal on drop).

use std::io::{self, Write};

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{RawMode, enable_vt, owns_console, window_size};

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::{RawMode, enable_vt, owns_console, window_size};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    Up,
    Down,
    PageUp,
    PageDown,
    Home,
    End,
    Tab,
    Enter,
    Esc,
    Char(char),
    CtrlC,
    Resize,
}

/// Alternate screen, hidden cursor, no auto-wrap (long lines are clipped instead of breaking the
/// layout), cleared.
fn enter_screen() {
    let mut out = io::stdout().lock();
    let _ = out.write_all(b"\x1b[?1049h\x1b[?25l\x1b[?7l\x1b[2J");
    let _ = out.flush();
}

/// Undoes `enter_screen`.
fn leave_screen() {
    let mut out = io::stdout().lock();
    let _ = out.write_all(b"\x1b[0m\x1b[?7h\x1b[?25h\x1b[?1049l");
    let _ = out.flush();
}

/// Decodes the first key in bytes read from a terminal (VT/xterm sequences, UTF-8 text).
///
/// Returns `None` when the bytes may be the start of a longer sequence (wait for more input),
/// otherwise the number of bytes consumed and the key, if they formed one we use. A lone ESC is
/// ambiguous (Esc key, or the start of a sequence); the caller decides after a short wait.
#[cfg(any(unix, test))]
fn parse_key(buf: &[u8]) -> Option<(usize, Option<Key>)> {
    /// Longest escape sequence we wait for before discarding it as garbage.
    const MAX_SEQ: usize = 16;
    let first = *buf.first()?;
    match first {
        0x1b => match buf.get(1) {
            None => None,
            Some(b'[') => {
                // CSI: parameters, then one final byte in 0x40..=0x7e.
                let Some(end) = buf.iter().skip(2).position(|b| (0x40..=0x7e).contains(b)).map(|i| i + 2) else {
                    return (buf.len() >= MAX_SEQ).then_some((buf.len(), None));
                };
                let key = match buf.get(2..=end)? {
                    b"A" => Some(Key::Up),
                    b"B" => Some(Key::Down),
                    b"H" | b"1~" | b"7~" => Some(Key::Home),
                    b"F" | b"4~" | b"8~" => Some(Key::End),
                    b"5~" => Some(Key::PageUp),
                    b"6~" => Some(Key::PageDown),
                    _ => None,
                };
                Some((end + 1, key))
            }
            Some(b'O') => {
                // SS3 (application cursor mode): one more byte.
                let key = match buf.get(2)? {
                    b'A' => Some(Key::Up),
                    b'B' => Some(Key::Down),
                    b'H' => Some(Key::Home),
                    b'F' => Some(Key::End),
                    _ => None,
                };
                Some((3, key))
            }
            Some(_) => Some((1, Some(Key::Esc))), // ESC followed by a separate key (Alt+key)
        },
        0x03 => Some((1, Some(Key::CtrlC))),
        b'\t' => Some((1, Some(Key::Tab))),
        b'\r' | b'\n' => Some((1, Some(Key::Enter))),
        b if b < 0x80 => Some((1, (!b.is_ascii_control()).then(|| Key::Char(char::from(b))))),
        _ => {
            // UTF-8: take one complete character, or wait for the rest of it.
            let want = match first {
                0xc2..=0xdf => 2,
                0xe0..=0xef => 3,
                0xf0..=0xf4 => 4,
                _ => return Some((1, None)), // not a valid leading byte
            };
            let bytes = buf.get(..want)?;
            match std::str::from_utf8(bytes) {
                Ok(s) => Some((want, s.chars().next().filter(|c| !c.is_control()).map(Key::Char))),
                Err(_) => Some((1, None)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_terminal_keys() {
        assert_eq!(parse_key(b"\x1b[A"), Some((3, Some(Key::Up))));
        assert_eq!(parse_key(b"\x1bOB"), Some((3, Some(Key::Down))));
        assert_eq!(parse_key(b"\x1b[5~"), Some((4, Some(Key::PageUp))));
        assert_eq!(parse_key(b"\x1b[1;5A"), Some((6, None)), "modified arrows are consumed, not used");
        assert_eq!(parse_key(b"\t"), Some((1, Some(Key::Tab))));
        assert_eq!(parse_key(b"\r"), Some((1, Some(Key::Enter))));
        assert_eq!(parse_key(b"\x03"), Some((1, Some(Key::CtrlC))));
        assert_eq!(parse_key(b"qx"), Some((1, Some(Key::Char('q')))));
        assert_eq!(parse_key("é".as_bytes()), Some((2, Some(Key::Char('é')))));
        assert_eq!(parse_key(b"\x7f"), Some((1, None)), "DEL is ignored");
    }

    #[test]
    fn waits_for_incomplete_input() {
        assert_eq!(parse_key(b""), None);
        assert_eq!(parse_key(b"\x1b"), None, "lone ESC: the caller decides after a short wait");
        assert_eq!(parse_key(b"\x1b["), None);
        assert_eq!(parse_key(b"\x1b[12"), None);
        assert_eq!(parse_key(b"\xc3"), None, "first byte of a two-byte character");
        assert_eq!(parse_key(b"\x1bx"), Some((1, Some(Key::Esc))));
    }

    #[test]
    fn hostile_input_is_bounded() {
        let long = *b"\x1b[11111111111111";
        assert_eq!(parse_key(&long), Some((16, None)), "an endless CSI is dropped, not buffered");
        assert_eq!(parse_key(b"\xff\xfe"), Some((1, None)));
        assert_eq!(parse_key(b"\xe2\x28\xa1"), Some((1, None)), "invalid UTF-8 is skipped");
    }
}
