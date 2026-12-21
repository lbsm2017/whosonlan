//! MAC vendor lookup from the embedded IEEE MA-L registry (`data/oui.tsv`).

use std::sync::OnceLock;

static DATA: &str = include_str!("../data/oui.tsv");
static TABLE: OnceLock<Vec<(u32, &'static str)>> = OnceLock::new();

fn table() -> &'static [(u32, &'static str)] {
    TABLE.get_or_init(|| {
        let mut t: Vec<(u32, &'static str)> = DATA
            .lines()
            .filter_map(|l| {
                let (hex, name) = l.split_once('\t')?;
                Some((u32::from_str_radix(hex, 16).ok()?, name.trim()))
            })
            .filter(|(_, n)| !n.is_empty())
            .collect();
        t.sort_unstable_by_key(|(k, _)| *k);
        t
    })
}

/// Vendor for a globally administered MAC; `None` when unknown or locally administered.
#[must_use]
pub fn vendor(mac: [u8; 6]) -> Option<&'static str> {
    if is_random(mac) {
        return None;
    }
    let key = u32::from_be_bytes([0, mac[0], mac[1], mac[2]]);
    let t = table();
    t.binary_search_by_key(&key, |(k, _)| *k)
        .ok()
        .and_then(|i| t.get(i))
        .map(|(_, n)| *n)
}

/// Locally administered bit: randomized/private MACs (phones, laptops) and virtual NICs.
#[must_use]
pub fn is_random(mac: [u8; 6]) -> bool {
    mac[0] & 0x02 != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_iot_vendors() {
        assert_eq!(vendor([0x24, 0x0a, 0xc4, 0, 0, 1]), Some("Espressif"));
        assert_eq!(vendor([0xd8, 0x3a, 0xdd, 0, 0, 1]), Some("Raspberry Pi"));
        assert_eq!(vendor([0xdc, 0xa6, 0x32, 0, 0, 1]), Some("Raspberry Pi"));
    }

    #[test]
    fn random_macs_have_no_vendor() {
        let phone = [0x5a, 0x11, 0x22, 0x33, 0x44, 0x55];
        assert!(is_random(phone));
        assert_eq!(vendor(phone), None);
        assert!(!is_random([0x24, 0x0a, 0xc4, 0, 0, 1]));
    }

    #[test]
    fn table_is_large_and_printable() {
        let t = table();
        assert!(t.len() > 30_000);
        let bad = t.iter().find(|(_, n)| !n.chars().all(|c| (' '..='~').contains(&c)));
        assert!(bad.is_none(), "non-printable vendor entry: {bad:?}");
    }
}
