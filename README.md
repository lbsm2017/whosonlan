<p align="center">
  <img src="assets/icon.png" width="112" alt="whosonlan icon: a magnifying glass over a network radar">
</p>

<h1 align="center">whosonlan</h1>

<p align="center">
  <b>Who's on my LAN?</b> A fast, tiny tool for Windows and macOS that finds every device on your network, and tells you what it is.
</p>

<p align="center">
  <img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue.svg">
  <img alt="Platform: Windows 10/11 and macOS" src="https://img.shields.io/badge/platform-Windows%2010%20%7C%2011%20%7C%20macOS-0078d4.svg">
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
- **Lightweight:** a single small executable. No installer, no admin rights, no Npcap or other driver, no
  runtime, no telemetry.

## Install

Build it from source with [Rust](https://rustup.rs) 1.88 or newer:

```
git clone https://github.com/lbsm2017/whosonlan
cd whosonlan
cargo build --release
```

The program is a single file you can copy anywhere:

- **Windows:** `target\release\whosonlan.exe`. Building needs the MSVC toolchain (Visual Studio Build
  Tools with the Windows SDK).
- **macOS:** `target/release/whosonlan`. Building needs the Xcode Command Line Tools
  (`xcode-select --install`).

> **macOS support is new** and has not yet been tested as widely as the Windows version. Please
> [open an issue](https://github.com/lbsm2017/whosonlan/issues) if something does not work.

## Usage

On Windows, double-click `whosonlan.exe` or run it in a terminal. On macOS, run it in Terminal:

```
whosonlan                          # interactive view
whosonlan --list                   # print the table and exit (for scripts and redirection)
whosonlan --subnet 192.168.1.0/24  # scan a specific on-link subnet (largest /20)
whosonlan --iface Ethernet         # pick an adapter by name ("Wi-Fi", "Ethernet"; on macOS "en0")
whosonlan --no-web                 # skip the 80/443/8080 check
whosonlan --no-color               # plain output (NO_COLOR is honoured too)
```

<p align="center">
  <img src="assets/screenshot-list.svg" alt="whosonlan --list printing a table of nine devices found in 3.3 seconds">
</p>

When the output is redirected, or with `--list` or `--no-color`, whosonlan prints the table instead of
opening the interactive view. In terminals that support links (Windows Terminal, iTerm2) you can also
Ctrl+click or Cmd+click an IP in the printed table to open that device's web page.

**macOS: allow Local Network access.** Since macOS 15, apps need permission to reach devices on your
network. The first time you run whosonlan, macOS asks whether your terminal app may "find devices on local
networks": choose **Allow**. If you dismissed the prompt and the scan finds nothing beyond your router,
enable your terminal under **System Settings > Privacy & Security > Local Network**.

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

| Step | Windows | macOS |
|---|---|---|
| Adapter | `GetAdaptersAddresses`: the adapter with a default gateway and the lowest metric | `getifaddrs` plus the routing table: the interface of the primary default route |
| Discovery | The neighbor cache (instant), plus parallel `SendARP` to every address | The ARP table (instant), plus an empty UDP datagram to every address, which makes the kernel ARP it; the ARP table is then read as replies arrive |
| Hostname | mDNS reverse lookup, then reverse DNS, then a NetBIOS node-status query | same |
| Vendor | Embedded IEEE MA-L registry (about 40,000 prefixes) | same |
| Web | TCP connect to 80, 443 and 8080. Only a connect: no request is sent. | same |

Every device on the segment answers ARP, even if it blocks ping, and neither method needs admin rights.

The pipeline streams. Live devices answer ARP within milliseconds, while silent addresses take seconds to
time out. Each device's name lookups and web check therefore start the moment it answers, and they finish
while the sweep is still waiting on empty addresses. A scan takes about as long as the ARP sweep alone,
which is the floor without a capture driver and admin rights.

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
- **macOS can list devices that just left.** macOS does not report whether a cached ARP entry is still
  reachable, so a device that disconnected in the last few minutes can still be listed until its entry
  expires (up to 20 minutes). Windows checks reachability, so it does not have this problem.
- **Windows and macOS only.** Linux would need its own adapter and ARP code; contributions are welcome.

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
- **Launching:** the browser and clipboard are opened by absolute path (`explorer.exe` and `clip.exe` from the
  Windows directory; `/usr/bin/open` and `/usr/bin/pbcopy` on macOS) without a shell, with a URL built only
  from the IP and port numbers.
- **Bounded resources:** the subnet size is capped, worker threads are bounded, and every network wait
  has a timeout or deadline.
- **Least privilege:** runs as a normal user. No telemetry, no files written, no traffic beyond the local subnet.
- **Unsafe code:** all `unsafe` is confined to the per-platform OS modules (`adapter`, `arp`, `console`,
  `launch`, the `sys` parts of `names` and `route`, and the open-files limit), each block with a `SAFETY:`
  note. The macOS routing-table decoder is safe code with checked access, and is tested against malformed
  input.
- **Supply chain:** three dependencies (`lexopt`; `windows-sys` on Windows, `libc` on macOS), versions pinned in `Cargo.lock`, checked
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

CI builds, lints and tests every push on Windows and macOS (it never runs a scan). From Windows you can
also lint the macOS code without a Mac:

```
rustup target add aarch64-apple-darwin
cargo clippy --all-targets --target aarch64-apple-darwin -- -D warnings
```

The generated assets have their generators in `scripts/`:

- `scripts/update-oui.ps1` refreshes `data/oui.tsv` from the IEEE registry over HTTPS. Review the diff
  before committing.
- `scripts/make-icon.ps1` draws `assets/icon.ico` and `assets/icon.png` from code.

## License

[MIT](LICENSE)
