<p align="center">
  <img src="assets/icon.png" width="112" alt="whosonlan icon: a magnifying glass over a network radar">
</p>

<h1 align="center">whosonlan</h1>

<p align="center">
  <b>Who's on my LAN?</b> A fast, tiny Windows tool that finds every device on your network, and tells you what it is.
</p>

<p align="center">
  <img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue.svg">
  <img alt="Platform: Windows 10/11" src="https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-0078d4.svg">
  <img alt="Written in Rust" src="https://img.shields.io/badge/written%20in-Rust-b7410e.svg">
</p>

whosonlan scans your local network and shows every connected device in about 3 seconds: IP address,
hostname, MAC address, manufacturer and web interface. Use it to get a quick picture of what's on your LAN,
find the address of a device, or spot one you don't recognise. Select any device and press **Tab** to look
closer: whosonlan checks its open ports, reads what each service reports about itself, and suggests what
the device probably is.

<p align="center">
  <img src="assets/screenshot-interactive.svg" alt="whosonlan interactive view: device table with a Shanghai High-Flying device selected, its open ports, a web login banner and a Solarman data logger identification">
</p>

<sub>Mock screenshots with made-up devices.</sub>

## Features

- **Fast.** Devices appear as they answer. A full /24 scan finishes in about 3 seconds.
- **Names, where any exist:** mDNS (Raspberry Pi, ESPHome, Apple, Linux), reverse DNS (names your router
  learned from DHCP) and NetBIOS (Windows, Samba).
- **Vendor from the MAC address,** from the embedded IEEE registry (Espressif, Raspberry Pi, Tuya, Shelly...).
  Phones and laptops that use a private MAC address are labelled `random MAC`.
- **Device investigation** with Tab. It shows open ports with their service, HTTP status, server and page
  title, SSH/FTP/Telnet banners, vendor discovery probes, and a "Likely: ..." guess. Risky services
  (Telnet, Android ADB, FTP) are flagged in red.
- **One click to the device.** Enter opens its web page, C copies its IP.
- **Lightweight:** a single ~1.4 MB `.exe`. No installer, no admin rights, no Npcap or other driver, no
  runtime, no telemetry.

## Install

Build it from source with Rust 1.88 or newer and the MSVC toolchain (the Visual Studio Build Tools with the
Windows SDK):

```
git clone https://github.com/lbsm2017/whosonlan
cd whosonlan
cargo build --release
```

The program is `target\release\whosonlan.exe`. Copy it anywhere: it is a single file.

## Usage

Double-click `whosonlan.exe`, or run it in a terminal:

```
whosonlan                          # interactive view
whosonlan --list                   # print the table and exit (for scripts and redirection)
whosonlan --subnet 192.168.1.0/24  # scan a specific on-link subnet (largest /20)
whosonlan --iface Ethernet         # pick an adapter by name
whosonlan --no-web                 # skip the 80/443/8080 check
whosonlan --no-color               # plain output (NO_COLOR is honoured too)
```

<p align="center">
  <img src="assets/screenshot-list.svg" alt="whosonlan --list printing a table of nine devices found in 3.3 seconds">
</p>

When the output is redirected, or with `--list` or `--no-color`, whosonlan prints the table instead of
opening the interactive view. In Windows Terminal you can also Ctrl+click an IP in the printed table to
open that device's web page.

### Interactive keys

| Key | Action |
|---|---|
| Up / Down, PgUp / PgDn, Home / End | Select a device |
| Tab | Investigate: scan 78 common ports, read banners and web page titles, run vendor probes |
| F | Full scan of all 65,535 TCP ports (up to about 35 s) |
| Enter | Open the device's web page in your browser |
| C | Copy the IP to the clipboard |
| R | Rescan the network |
| Esc | Stop the running investigation, or quit |
| Q | Quit (the final table stays in the terminal) |

## How it works

| Step | Method |
|---|---|
| Adapter | `GetAdaptersAddresses`: the active IPv4 adapter with a default gateway and the lowest metric |
| Discovery | The OS neighbor cache (instant), plus parallel `SendARP` to every address. Every device on the segment answers ARP, even if it blocks ping. |
| Hostname | mDNS reverse lookup, then reverse DNS, then a NetBIOS node-status query |
| Vendor | Embedded IEEE MA-L registry (about 40,000 prefixes) |
| Web | TCP connect to 80, 443 and 8080. Only a connect: no request is sent. |

The pipeline streams. Live devices answer ARP within milliseconds, while each silent address holds a worker
for the Windows ARP timeout of about 3 seconds. Each device's name lookups and web check therefore start the
moment it answers, and they finish while the sweep is still waiting on empty addresses. A scan takes about
as long as the ARP sweep alone, which is the floor without a capture driver and admin rights.

Networks larger than /22 are narrowed to your own /24 unless you pass `--subnet`.

## Limitations

- **Many IoT devices have no discoverable name.** Tuya, BroadLink and most ESP32 firmwares send their name
  only to the router in the DHCP request, and run no mDNS or NetBIOS. The name then exists only in the
  router's DHCP lease table. To see it in whosonlan, make your router publish DHCP names in its DNS
  (OpenWrt, pfSense, Fritz!Box and Pi-hole do this by default; on MikroTik add a DHCP lease script that
  creates static DNS entries). Otherwise, identify the device by vendor, MAC and the Tab investigation.
- **Only your own network segment is visible.** Guest Wi-Fi with client isolation, other VLANs, and devices
  behind another router are out of reach for ARP.
- **Sleeping devices can be missed.** Battery or power-saving devices may sleep through the sweep: press R
  to rescan, or wake the device.
- **Windows only.** It is built on the Win32 IP Helper and console APIs.

## Security

Every byte received from the network is treated as hostile input:

- **Terminal safety:** names, banners and page titles are stripped of control characters (so no ANSI or OSC
  escape injection), of bidi overrides and of zero-width characters, and are length-capped. Links are built
  only from the scanner's own IP value.
- **Parsing:** DNS, NetBIOS and HTTP decoders use checked access only, and the tests feed them truncated and
  malformed packets. Compression pointers are capped at 16 jumps and names at 255 bytes. An answer is
  accepted only from the queried IP and port, and only with that host's transaction ID.
- **Investigation is look-only:** a TCP connect scan, one `GET /` per web port (redirects are not followed,
  and the response is capped at 16 KB), passive banner reads, and documented vendor discovery probes. No
  credentials are ever sent, and nothing is written to the device.
- **Launching:** the browser and clipboard are opened by absolute path (`explorer.exe`, `clip.exe` from the
  Windows directory) without a shell, with a URL built only from the IP and port numbers.
- **Bounded resources:** the subnet size is capped, worker threads are bounded, and every network wait
  has a timeout or deadline.
- **Least privilege:** runs as a normal user. No telemetry, no files written, no traffic beyond the local subnet.
- **Unsafe code:** all `unsafe` is confined to the Win32 FFI modules (`adapter`, `arp`, `console`, `launch`,
  and two small submodules of `names`), each block with a `SAFETY:` note.
- **Supply chain:** two dependencies (`windows-sys`, `lexopt`), versions pinned in `Cargo.lock`, checked
  with `cargo audit` and `cargo deny` (licences, bans, crates.io-only sources). The build script only runs
  the Windows SDK resource compiler to embed the icon: no network, no downloads.

**Only scan networks you own or are allowed to administer.**

## Development

```
cargo test
cargo clippy --all-targets -- -D warnings
cargo audit                                 # known vulnerabilities (RustSec)
cargo deny check bans licenses sources      # licences, duplicate crates, crates.io only
```

The generated assets have their generators in `scripts/`:

- `scripts/update-oui.ps1` refreshes `data/oui.tsv` from the IEEE registry over HTTPS. Review the diff
  before committing.
- `scripts/make-icon.ps1` draws `assets/icon.ico` and `assets/icon.png` from code.

## License

[MIT](LICENSE)
