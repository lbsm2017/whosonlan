//! Host discovery: find which addresses on the local link answer ARP, and their MAC addresses.
//!
//! Each platform provides:
//! - `sweep(targets, src, done, cancel, found)`: resolves every target, calling `found` the moment
//!   a device answers, counting finished addresses in `done`, stopping early when `cancel` is set.
//! - `neighbors(subnet)`: devices the OS already knows to be on the link (instant).

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{neighbors, sweep};

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::{neighbors, sweep};

pub type Mac = [u8; 6];

/// Rejects all-zero, broadcast and multicast hardware addresses.
#[must_use]
pub fn valid_unicast(m: Mac) -> bool {
    m != [0; 6] && m != [0xff; 6] && m[0] & 0x01 == 0
}

#[cfg(test)]
mod tests {
    use super::valid_unicast;

    #[test]
    fn mac_filter() {
        assert!(valid_unicast([0x24, 0x0a, 0xc4, 1, 2, 3]));
        assert!(!valid_unicast([0; 6]));
        assert!(!valid_unicast([0xff; 6]));
        assert!(!valid_unicast([0x01, 0x00, 0x5e, 0, 0, 1])); // IPv4 multicast
    }
}
