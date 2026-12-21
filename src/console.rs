//! Windows console helpers: VT colour output, "started by double-click" detection, and a raw
//! keyboard mode for the interactive view.
#![allow(unsafe_code)]

use std::io::{self, Write};
use std::time::Duration;

use windows_sys::Win32::Foundation::{HANDLE, WAIT_OBJECT_0};
use windows_sys::Win32::System::Console::{
    CONSOLE_MODE, CONSOLE_SCREEN_BUFFER_INFO, ENABLE_EXTENDED_FLAGS, ENABLE_VIRTUAL_TERMINAL_PROCESSING,
    ENABLE_WINDOW_INPUT, FlushConsoleInputBuffer, GetConsoleMode, GetConsoleProcessList,
    GetConsoleScreenBufferInfo, GetStdHandle, INPUT_RECORD, KEY_EVENT, LEFT_CTRL_PRESSED, RIGHT_CTRL_PRESSED,
    ReadConsoleInputW, STD_ERROR_HANDLE, STD_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
    SetConsoleMode, WINDOW_BUFFER_SIZE_EVENT,
};
use windows_sys::Win32::System::Threading::WaitForSingleObject;

/// Enables VT escape processing on stdout and stderr. Returns true if stdout supports it.
pub fn enable_vt() -> bool {
    let out = enable_on(STD_OUTPUT_HANDLE);
    let _ = enable_on(STD_ERROR_HANDLE);
    out
}

fn std_handle(which: STD_HANDLE) -> Option<HANDLE> {
    // SAFETY: GetStdHandle has no preconditions.
    let h = unsafe { GetStdHandle(which) };
    (!h.is_null() && h as isize != -1).then_some(h)
}

fn get_mode(h: HANDLE) -> Option<CONSOLE_MODE> {
    let mut mode = 0;
    // SAFETY: valid out-pointer; fails cleanly (returns 0) for non-console handles.
    (unsafe { GetConsoleMode(h, &raw mut mode) } != 0).then_some(mode)
}

fn set_mode(h: HANDLE, mode: CONSOLE_MODE) -> bool {
    // SAFETY: plain value call; fails cleanly for non-console handles.
    unsafe { SetConsoleMode(h, mode) != 0 }
}

fn enable_on(which: STD_HANDLE) -> bool {
    let Some(h) = std_handle(which) else { return false };
    let Some(mode) = get_mode(h) else { return false };
    mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0 || set_mode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING)
}

/// True when this process is the only one attached to its console, i.e. Explorer created the
/// console for us (double-click) and it will vanish as soon as we exit.
pub fn owns_console() -> bool {
    let mut pids = [0u32; 4];
    // SAFETY: `pids` is a writable buffer of the stated length.
    let n = unsafe { GetConsoleProcessList(pids.as_mut_ptr(), 4) };
    n == 1
}

/// Visible window size in (columns, rows).
pub fn window_size() -> (usize, usize) {
    let fallback = (100, 30);
    let Some(h) = std_handle(STD_OUTPUT_HANDLE) else { return fallback };
    let mut info = CONSOLE_SCREEN_BUFFER_INFO::default();
    // SAFETY: valid out-pointer to a properly sized struct.
    if unsafe { GetConsoleScreenBufferInfo(h, &raw mut info) } == 0 {
        return fallback;
    }
    let w = i32::from(info.srWindow.Right) - i32::from(info.srWindow.Left) + 1;
    let h = i32::from(info.srWindow.Bottom) - i32::from(info.srWindow.Top) + 1;
    match (usize::try_from(w), usize::try_from(h)) {
        (Ok(w), Ok(h)) if w >= 20 && h >= 8 => (w, h),
        _ => fallback,
    }
}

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

/// Raw keyboard + alternate screen. Restores everything on drop.
#[derive(Debug)]
pub struct RawMode {
    input: HANDLE,
    old_input: CONSOLE_MODE,
}

impl RawMode {
    /// Switches to key-event input (no line editing, no echo, Ctrl+C delivered as a key, quick-edit
    /// selection off so a stray click cannot freeze the UI) and to the alternate screen.
    pub fn enter() -> Option<Self> {
        let input = std_handle(STD_INPUT_HANDLE)?;
        let old_input = get_mode(input)?;
        if !set_mode(input, ENABLE_WINDOW_INPUT | ENABLE_EXTENDED_FLAGS) {
            return None;
        }
        // SAFETY: valid console input handle.
        unsafe { FlushConsoleInputBuffer(input) };
        let mut out = io::stdout().lock();
        // alt screen, hide cursor, no auto-wrap (long lines are clipped instead of breaking layout)
        let _ = out.write_all(b"\x1b[?1049h\x1b[?25l\x1b[?7l\x1b[2J");
        let _ = out.flush();
        Some(Self { input, old_input })
    }

    /// Waits up to `timeout` for a key or resize event.
    pub fn read_key(&self, timeout: Duration) -> Option<Key> {
        let ms = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX);
        // SAFETY: valid console input handle; the wait does not touch memory we own.
        if unsafe { WaitForSingleObject(self.input, ms) } != WAIT_OBJECT_0 {
            return None;
        }
        let mut rec = INPUT_RECORD::default();
        let mut n = 0u32;
        // SAFETY: one writable INPUT_RECORD and a valid count out-pointer.
        if unsafe { ReadConsoleInputW(self.input, &raw mut rec, 1, &raw mut n) } == 0 || n != 1 {
            return None;
        }
        match u32::from(rec.EventType) {
            WINDOW_BUFFER_SIZE_EVENT => Some(Key::Resize),
            KEY_EVENT => {
                // SAFETY: EventType says the union holds a KEY_EVENT_RECORD.
                let k = unsafe { rec.Event.KeyEvent };
                if k.bKeyDown == 0 {
                    return None;
                }
                // SAFETY: every u16 is a valid value of the UnicodeChar member.
                let ch = unsafe { k.uChar.UnicodeChar };
                map_key(k.wVirtualKeyCode, ch, k.dwControlKeyState)
            }
            _ => None,
        }
    }
}

fn map_key(vk: u16, ch: u16, state: u32) -> Option<Key> {
    let ctrl = state & (LEFT_CTRL_PRESSED | RIGHT_CTRL_PRESSED) != 0;
    Some(match vk {
        0x26 => Key::Up,
        0x28 => Key::Down,
        0x21 => Key::PageUp,
        0x22 => Key::PageDown,
        0x24 => Key::Home,
        0x23 => Key::End,
        0x09 => Key::Tab,
        0x0D => Key::Enter,
        0x1B => Key::Esc,
        0x43 if ctrl => Key::CtrlC,
        _ => match char::from_u32(u32::from(ch)) {
            Some(c) if !c.is_control() => Key::Char(c),
            _ => return None,
        },
    })
}

impl Drop for RawMode {
    fn drop(&mut self) {
        let mut out = io::stdout().lock();
        let _ = out.write_all(b"\x1b[0m\x1b[?7h\x1b[?25h\x1b[?1049l");
        let _ = out.flush();
        let _ = set_mode(self.input, self.old_input);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Console::SHIFT_PRESSED;

    #[test]
    fn key_mapping() {
        assert_eq!(map_key(0x26, 0, 0), Some(Key::Up));
        assert_eq!(map_key(0x09, 9, 0), Some(Key::Tab));
        assert_eq!(map_key(0x43, 3, LEFT_CTRL_PRESSED), Some(Key::CtrlC));
        assert_eq!(map_key(0x51, u16::from(b'q'), 0), Some(Key::Char('q')));
        assert_eq!(map_key(0x10, 0, SHIFT_PRESSED), None); // bare Shift
    }
}
