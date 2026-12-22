//! Hostname discovery: mDNS reverse PTR, `NetBIOS` node status, and system reverse DNS.
//!
//! Everything received here is written by whoever controls the remote device, so all decoders
//! are total functions over `&[u8]` using checked access only, and replies are accepted only
//! from the queried address and port with the transaction ID we assigned to that address.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MDNS_PORT: u16 = 5353;
const MDNS_GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const NETBIOS_PORT: u16 = 137;
const MAX_DATAGRAM: usize = 1500;
const MAX_NAME_LEN: usize = 255;
const MAX_POINTER_JUMPS: usize = 16;
const TYPE_PTR: u16 = 12;
const TYPE_NBSTAT: u16 = 0x21;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Mdns,
    Dns,
    NetBios,
}

impl Source {
    /// Which answer wins when a host has several names: mDNS (the device's own), then the
    /// router's DHCP/DNS name, then `NetBIOS`.
    #[must_use]
    pub fn rank(self) -> u8 {
        match self {
            Self::Mdns => 3,
            Self::Dns => 2,
            Self::NetBios => 1,
        }
    }
}

/// Receives names as they are resolved: (host, raw name as received, which protocol).
pub type Sink<'a> = &'a (dyn Fn(Ipv4Addr, String, Source) + Sync);

/// How often the streaming loops check for new hosts and expired queries.
const POLL: Duration = Duration::from_millis(20);

/// Resolves every host that arrives on `hosts` with one protocol, as soon as it arrives, giving
/// each host `budget` to answer. Returns once `hosts` is closed and every query has been answered
/// or has expired, or when `cancel` is set. Run one of these per protocol, in parallel.
pub fn stream(
    source: Source,
    hosts: &Receiver<Ipv4Addr>,
    bind: Ipv4Addr,
    budget: Duration,
    cancel: &AtomicBool,
    sink: Sink<'_>,
) {
    match source {
        Source::Mdns => udp_stream(hosts, bind, &MDNS, budget, cancel, &|ip, n| sink(ip, n, Source::Mdns)),
        Source::NetBios => udp_stream(hosts, bind, &NETBIOS, budget, cancel, &|ip, n| sink(ip, n, Source::NetBios)),
        Source::Dns => rdns_stream(hosts, budget, cancel, &|ip, n| sink(ip, n, Source::Dns)),
    }
}

/// Drains newly arrived hosts into `on_new`; returns false once the sender side is gone.
fn take_new(hosts: &Receiver<Ipv4Addr>, mut on_new: impl FnMut(Ipv4Addr)) -> bool {
    loop {
        match hosts.try_recv() {
            Ok(ip) => on_new(ip),
            Err(TryRecvError::Empty) => return true,
            Err(TryRecvError::Disconnected) => return false,
        }
    }
}

/// One UDP name protocol: where queries go, how they are built, and how answers are decoded.
struct Proto {
    /// Port the answer must come from (the device's service port).
    port: u16,
    /// Send queries to this multicast group instead of the device itself.
    group: Option<Ipv4Addr>,
    build: fn(Ipv4Addr, u16) -> Vec<u8>,
    parse: fn(&[u8], u16) -> Option<String>,
}

/// mDNS: many responders (Avahi included) ignore queries sent straight to their IP but answer a
/// multicast query with the QU bit by unicasting back to our port, from their own address.
const MDNS: Proto = Proto { port: MDNS_PORT, group: Some(MDNS_GROUP), build: mdns_query, parse: parse_mdns_ptr };
const NETBIOS: Proto = Proto { port: NETBIOS_PORT, group: None, build: netbios_query, parse: parse_netbios };

/// One outstanding query.
struct Query {
    id: u16,
    sent: Instant,
    resent: bool,
}

/// Queries each arriving host from a single socket, resends once to a host still silent after a
/// third of its budget, and reports validated answers as they come. An answer counts only if it
/// comes from the queried host's own IP and service port and carries that host's query ID; a
/// host that does not answer within `budget` is dropped.
fn udp_stream(
    hosts: &Receiver<Ipv4Addr>,
    bind: Ipv4Addr,
    proto: &Proto,
    budget: Duration,
    cancel: &AtomicBool,
    sink: &(dyn Fn(Ipv4Addr, String) + Sync),
) {
    let Ok(sock) = UdpSocket::bind(SocketAddrV4::new(bind, 0)) else { return };
    if proto.group.is_some() && (!sys::set_multicast_if(&sock, bind) || sock.set_multicast_ttl_v4(1).is_err()) {
        return;
    }
    if sock.set_read_timeout(Some(POLL)).is_err() {
        return;
    }
    let (port, build, parse) = (proto.port, proto.build, proto.parse);
    let send = |ip: Ipv4Addr, id: u16| {
        let _ = sock.send_to(&build(ip, id), SocketAddrV4::new(proto.group.unwrap_or(ip), port));
    };
    let mut next_id = transaction_base();
    let mut pending: HashMap<Ipv4Addr, Query> = HashMap::new();
    let mut open = true;
    let mut buf = [0u8; MAX_DATAGRAM];
    while !cancel.load(Ordering::Relaxed) && (open || !pending.is_empty()) {
        open = open
            && take_new(hosts, |ip| {
                pending.entry(ip).or_insert_with(|| {
                    let id = next_id;
                    next_id = next_id.wrapping_add(1);
                    send(ip, id);
                    Query { id, sent: Instant::now(), resent: false }
                });
            });
        let now = Instant::now();
        pending.retain(|_, q| now.duration_since(q.sent) < budget);
        for (ip, q) in &mut pending {
            if !q.resent && now.duration_since(q.sent) >= budget / 3 {
                send(*ip, q.id);
                q.resent = true;
            }
        }
        // Errors are timeouts (nothing arrived this poll) or WSAECONNRESET, which Windows reports
        // on recv for an ICMP port-unreachable caused by an earlier send; both mean keep going.
        if let Ok((len, SocketAddr::V4(from))) = sock.recv_from(&mut buf) {
            let ip = *from.ip();
            let Some(q) = pending.get(&ip) else { continue };
            if from.port() != port {
                continue;
            }
            if let Some(name) = buf.get(..len).and_then(|b| parse(b, q.id)) {
                pending.remove(&ip);
                sink(ip, name);
            }
        }
    }
}

fn transaction_base() -> u16 {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.subsec_nanos());
    u16::try_from((nanos ^ std::process::id()) & 0xffff).unwrap_or(0x5a5a)
}

// ---------------------------------------------------------------------------------------------
// Packet builders and parsers (pure)
// ---------------------------------------------------------------------------------------------

/// DNS header + one question; `flags = 0` (standard query, no recursion needed for mDNS/NBNS).
fn header(id: u16, flags: u16) -> Vec<u8> {
    let mut p = Vec::with_capacity(64);
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&flags.to_be_bytes());
    p.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]); // QD=1 AN=0 NS=0 AR=0
    p
}

/// mDNS reverse lookup: PTR `d.c.b.a.in-addr.arpa`, class IN with the QU (unicast-response) bit.
/// Sent from an ephemeral port, so responders treat it as a legacy unicast query and answer
/// directly to us with our ID echoed (RFC 6762 §5.4, §6.7).
#[must_use]
pub fn mdns_query(ip: Ipv4Addr, id: u16) -> Vec<u8> {
    let mut p = header(id, 0);
    let o = ip.octets();
    for label in [o[3].to_string(), o[2].to_string(), o[1].to_string(), o[0].to_string()] {
        push_label(&mut p, label.as_bytes());
    }
    push_label(&mut p, b"in-addr");
    push_label(&mut p, b"arpa");
    p.push(0);
    p.extend_from_slice(&TYPE_PTR.to_be_bytes());
    p.extend_from_slice(&0x8001u16.to_be_bytes()); // class IN + QU bit
    p
}

/// `NetBIOS` node-status request for the wildcard name `*`.
#[must_use]
pub fn netbios_query(_ip: Ipv4Addr, id: u16) -> Vec<u8> {
    let mut p = header(id, 0);
    let mut raw = [0u8; 16];
    raw[0] = b'*';
    let mut enc = [0u8; 32];
    // First-level encoding (RFC 1001 §14.1): each nibble becomes 'A' + nibble.
    for ([hi, lo], b) in enc.as_chunks_mut::<2>().0.iter_mut().zip(raw) {
        *hi = b'A' + (b >> 4);
        *lo = b'A' + (b & 0x0f);
    }
    push_label(&mut p, &enc);
    p.push(0);
    p.extend_from_slice(&TYPE_NBSTAT.to_be_bytes());
    p.extend_from_slice(&1u16.to_be_bytes());
    p
}

fn push_label(p: &mut Vec<u8>, label: &[u8]) {
    let len = u8::try_from(label.len().min(63)).unwrap_or(63);
    p.push(len);
    p.extend_from_slice(label.get(..usize::from(len)).unwrap_or_default());
}

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

/// Validates the response header; returns (question count, answer count).
fn check_header(msg: &[u8], id: u16) -> Option<(u16, u16)> {
    let flags = be16(msg, 2)?;
    let is_response = flags & 0x8000 != 0;
    let rcode = flags & 0x000f;
    (be16(msg, 0)? == id && is_response && rcode == 0).then_some(())?;
    Some((be16(msg, 4)?, be16(msg, 6)?))
}

/// Decodes a (possibly compressed) domain name starting at `pos`.
/// Returns the dotted name and the offset just past the name in the original record.
pub fn read_name(msg: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut out: Vec<u8> = Vec::new();
    let mut end = None;
    let mut jumps = 0;
    loop {
        let len = *msg.get(pos)?;
        match len {
            0 => {
                return Some((String::from_utf8_lossy(&out).into_owned(), end.unwrap_or(pos + 1)));
            }
            l if l & 0xc0 == 0xc0 => {
                jumps += 1;
                if jumps > MAX_POINTER_JUMPS {
                    return None;
                }
                let target = usize::from(be16(msg, pos)? & 0x3fff);
                end.get_or_insert(pos + 2);
                if target >= msg.len() {
                    return None;
                }
                pos = target;
            }
            l if l & 0xc0 != 0 => return None, // reserved label types
            l => {
                let l = usize::from(l);
                let label = msg.get(pos + 1..pos + 1 + l)?;
                if !out.is_empty() {
                    out.push(b'.');
                }
                out.extend_from_slice(label);
                if out.len() > MAX_NAME_LEN {
                    return None;
                }
                pos += 1 + l;
            }
        }
    }
}

/// Skips `count` question entries starting at `pos`.
fn skip_questions(msg: &[u8], mut pos: usize, count: u16) -> Option<usize> {
    for _ in 0..count {
        let (_, next) = read_name(msg, pos)?;
        pos = next.checked_add(4)?;
        (pos <= msg.len()).then_some(())?;
    }
    Some(pos)
}

/// Extracts the target of the first PTR answer.
#[must_use]
pub fn parse_mdns_ptr(msg: &[u8], id: u16) -> Option<String> {
    let (qd, an) = check_header(msg, id)?;
    let mut pos = skip_questions(msg, 12, qd)?;
    for _ in 0..an.min(32) {
        let (_, next) = read_name(msg, pos)?;
        let rtype = be16(msg, next)?;
        let rdlen = usize::from(be16(msg, next + 8)?);
        let rdata = next + 10;
        msg.get(rdata..rdata + rdlen)?;
        if rtype == TYPE_PTR {
            let (name, _) = read_name(msg, rdata)?;
            return (!name.is_empty()).then_some(name);
        }
        pos = rdata + rdlen;
    }
    None
}

/// Extracts the first unique (non-group) workstation name (suffix 0x00) from a node-status reply.
#[must_use]
pub fn parse_netbios(msg: &[u8], id: u16) -> Option<String> {
    let (qd, an) = check_header(msg, id)?;
    (an >= 1).then_some(())?;
    let pos = skip_questions(msg, 12, qd)?;
    let (_, next) = read_name(msg, pos)?;
    (be16(msg, next)? == TYPE_NBSTAT).then_some(())?;
    let rdlen = usize::from(be16(msg, next + 8)?);
    let rdata = msg.get(next + 10..next + 10 + rdlen)?;
    let count = usize::from(*rdata.first()?);
    let mut fallback = None;
    for i in 0..count {
        let entry = rdata.get(1 + i * 18..1 + i * 18 + 18)?;
        let name = entry.get(..15)?;
        let suffix = *entry.get(15)?;
        let group = be16(entry, 16)? & 0x8000 != 0;
        let text = String::from_utf8_lossy(name).trim_end_matches([' ', '\0']).to_string();
        if text.is_empty() {
            continue;
        }
        if suffix == 0x00 && !group {
            return Some(text);
        }
        if suffix == 0x20 && fallback.is_none() {
            fallback = Some(text);
        }
    }
    fallback
}

/// Drops the trailing dot and common home-network suffixes, rejects bare IP strings.
#[must_use]
pub fn tidy(name: &str) -> String {
    let mut n = name.trim().trim_end_matches('.').to_string();
    for suffix in [".local", ".lan", ".home", ".home.arpa", ".localdomain", ".fritz.box", ".station", ".domain"] {
        if n.len() > suffix.len() && n.to_ascii_lowercase().ends_with(suffix) {
            n.truncate(n.len() - suffix.len());
            break;
        }
    }
    if n.parse::<Ipv4Addr>().is_ok() || n.ends_with("in-addr.arpa") {
        return String::new();
    }
    n
}

// ---------------------------------------------------------------------------------------------
// System reverse DNS. The OS lookup blocks, so each one runs on a detached thread and is
// abandoned when its budget runs out.
// ---------------------------------------------------------------------------------------------

/// Starts one lookup per arriving host and reports the names that come back within `budget`.
/// Lookups still running after that are abandoned (their late answers are discarded).
fn rdns_stream(hosts: &Receiver<Ipv4Addr>, budget: Duration, cancel: &AtomicBool, sink: &(dyn Fn(Ipv4Addr, String) + Sync)) {
    sys::init();
    let (tx, results) = mpsc::channel();
    let mut pending: HashMap<Ipv4Addr, Instant> = HashMap::new();
    let mut open = true;
    while !cancel.load(Ordering::Relaxed) && (open || !pending.is_empty()) {
        open = open
            && take_new(hosts, |ip| {
                if pending.contains_key(&ip) {
                    return;
                }
                let tx = tx.clone();
                let spawned = thread::Builder::new().stack_size(64 * 1024).spawn(move || {
                    if let Some(name) = sys::reverse_lookup(ip) {
                        let _ = tx.send((ip, name));
                    }
                });
                if spawned.is_ok() {
                    pending.insert(ip, Instant::now());
                }
            });
        let now = Instant::now();
        pending.retain(|_, sent| now.duration_since(*sent) < budget);
        if let Ok((ip, name)) = results.recv_timeout(POLL)
            && pending.remove(&ip).is_some()
        {
            sink(ip, name);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// OS calls: multicast egress interface (std has no IP_MULTICAST_IF setter) and reverse lookup.
// ---------------------------------------------------------------------------------------------

#[cfg(windows)]
mod sys {
    #![allow(unsafe_code)]

    use std::net::{Ipv4Addr, UdpSocket};
    use std::os::windows::io::AsRawSocket;
    use std::sync::Once;
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, GetNameInfoW, IN_ADDR, IN_ADDR_0, IP_MULTICAST_IF, IPPROTO_IP, NI_NAMEREQD, SOCKADDR, SOCKADDR_IN,
        SOCKET, WSADATA, WSAStartup, setsockopt,
    };

    static WSA: Once = Once::new();

    /// Initialises `WinSock` for `GetNameInfoW` (std does this lazily only for its own sockets).
    pub fn init() {
        WSA.call_once(|| {
            let mut data: WSADATA = WSADATA::default();
            // SAFETY: valid out-pointer; WSAStartup is ref-counted and safe to call alongside std.
            let _ = unsafe { WSAStartup(0x0202, &raw mut data) };
        });
    }

    /// Pins outgoing multicast on `sock` to the adapter that owns `ifaddr`.
    pub fn set_multicast_if(sock: &UdpSocket, ifaddr: Ipv4Addr) -> bool {
        let Ok(raw) = SOCKET::try_from(sock.as_raw_socket()) else { return false };
        let addr = ifaddr.octets(); // IN_ADDR in network byte order
        // SAFETY: `raw` is the live socket owned by `sock` for the duration of the call, and
        // `optval` points to 4 readable bytes, matching `optlen`.
        let rc = unsafe { setsockopt(raw, IPPROTO_IP, IP_MULTICAST_IF, addr.as_ptr(), 4) };
        rc == 0
    }

    pub fn reverse_lookup(ip: Ipv4Addr) -> Option<String> {
        let sin = SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: 0,
            sin_addr: IN_ADDR { S_un: IN_ADDR_0 { S_addr: u32::from_ne_bytes(ip.octets()) } },
            sin_zero: [0; 8],
        };
        let mut host = [0u16; 1025];
        // SAFETY: `sin` is a fully initialised SOCKADDR_IN of the stated size; `host` is a writable
        // buffer of the stated length; no service buffer is requested.
        let rc = unsafe {
            GetNameInfoW(
                (&raw const sin).cast::<SOCKADDR>(),
                i32::try_from(size_of::<SOCKADDR_IN>()).ok()?,
                host.as_mut_ptr(),
                u32::try_from(host.len()).ok()?,
                std::ptr::null_mut(),
                0,
                i32::try_from(NI_NAMEREQD).ok()?,
            )
        };
        if rc != 0 {
            return None;
        }
        let len = host.iter().position(|&c| c == 0).unwrap_or(host.len());
        let name = String::from_utf16_lossy(host.get(..len)?);
        (!name.is_empty()).then_some(name)
    }
}

#[cfg(target_os = "macos")]
mod sys {
    #![allow(unsafe_code)]

    use std::ffi::CStr;
    use std::net::{Ipv4Addr, UdpSocket};
    use std::os::fd::AsRawFd;

    pub fn init() {}

    /// Pins outgoing multicast on `sock` to the interface that owns `ifaddr`.
    pub fn set_multicast_if(sock: &UdpSocket, ifaddr: Ipv4Addr) -> bool {
        let addr = libc::in_addr { s_addr: u32::from_ne_bytes(ifaddr.octets()) };
        let Ok(len) = libc::socklen_t::try_from(size_of::<libc::in_addr>()) else { return false };
        // SAFETY: the fd belongs to `sock`, alive for the call; `optval` points to one in_addr.
        let rc = unsafe {
            libc::setsockopt(sock.as_raw_fd(), libc::IPPROTO_IP, libc::IP_MULTICAST_IF, (&raw const addr).cast(), len)
        };
        rc == 0
    }

    pub fn reverse_lookup(ip: Ipv4Addr) -> Option<String> {
        let sin = libc::sockaddr_in {
            sin_len: u8::try_from(size_of::<libc::sockaddr_in>()).ok()?,
            sin_family: u8::try_from(libc::AF_INET).ok()?,
            sin_port: 0,
            sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(ip.octets()) },
            sin_zero: [0; 8],
        };
        let mut host = [0 as libc::c_char; 1025];
        // SAFETY: `sin` is a fully initialised sockaddr_in of the stated size; `host` is writable
        // for its stated length and NUL-terminated by getnameinfo on success; no service buffer.
        let rc = unsafe {
            libc::getnameinfo(
                (&raw const sin).cast::<libc::sockaddr>(),
                libc::socklen_t::try_from(size_of::<libc::sockaddr_in>()).ok()?,
                host.as_mut_ptr(),
                libc::socklen_t::try_from(host.len()).ok()?,
                std::ptr::null_mut(),
                0,
                libc::NI_NAMEREQD,
            )
        };
        if rc != 0 {
            return None;
        }
        // SAFETY: on success the buffer holds a NUL-terminated string.
        let name = unsafe { CStr::from_ptr(host.as_ptr()) }.to_string_lossy().into_owned();
        (!name.is_empty()).then_some(name)
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// Builds a response to `query` with the given answer records appended.
    fn respond(query: &[u8], answers: &[u8], an: u16) -> Vec<u8> {
        let mut r = query.to_vec();
        r[2] = 0x84; // QR=1, AA=1
        r[3] = 0x00;
        r[6..8].copy_from_slice(&an.to_be_bytes());
        r.extend_from_slice(answers);
        r
    }

    fn ptr_answer(target: &[&str]) -> Vec<u8> {
        let mut a = vec![0xc0, 0x0c]; // name -> pointer to question
        a.extend_from_slice(&TYPE_PTR.to_be_bytes());
        a.extend_from_slice(&[0x80, 0x01, 0, 0, 0, 120]);
        let mut rdata = Vec::new();
        for l in target {
            push_label(&mut rdata, l.as_bytes());
        }
        rdata.push(0);
        a.extend_from_slice(&u16::try_from(rdata.len()).expect("small").to_be_bytes());
        a.extend_from_slice(&rdata);
        a
    }

    #[test]
    fn mdns_query_layout() {
        let q = mdns_query(Ipv4Addr::new(192, 168, 1, 42), 0xbeef);
        assert_eq!(&q[..2], &[0xbe, 0xef]);
        assert_eq!(&q[4..6], &[0, 1]);
        let (name, end) = read_name(&q, 12).expect("name");
        assert_eq!(name, "42.1.168.192.in-addr.arpa");
        assert_eq!(&q[end..], &[0, 12, 0x80, 1]);
    }

    #[test]
    fn mdns_ptr_roundtrip() {
        let q = mdns_query(Ipv4Addr::new(192, 168, 1, 42), 7);
        let r = respond(&q, &ptr_answer(&["raspberrypi", "local"]), 1);
        assert_eq!(parse_mdns_ptr(&r, 7).as_deref(), Some("raspberrypi.local"));
        assert_eq!(parse_mdns_ptr(&r, 8), None, "wrong transaction id must be rejected");
    }

    #[test]
    fn rejects_queries_and_errors() {
        let q = mdns_query(Ipv4Addr::new(10, 0, 0, 1), 1);
        assert_eq!(parse_mdns_ptr(&q, 1), None, "a query is not a response");
        let mut r = respond(&q, &ptr_answer(&["x"]), 1);
        r[3] = 0x03; // NXDOMAIN
        assert_eq!(parse_mdns_ptr(&r, 1), None);
    }

    #[test]
    fn pointer_loop_is_bounded() {
        let mut m = vec![0u8; 12];
        m.extend_from_slice(&[0xc0, 12]); // points to itself
        assert_eq!(read_name(&m, 12), None);
        let mut two = vec![0u8; 12];
        two.extend_from_slice(&[0xc0, 14, 0xc0, 12]); // A -> B -> A
        assert_eq!(read_name(&two, 12), None);
    }

    #[test]
    fn malformed_inputs_never_panic() {
        let q = mdns_query(Ipv4Addr::new(10, 0, 0, 1), 1);
        let good = respond(&q, &ptr_answer(&["host"]), 1);
        for cut in 0..good.len() {
            let _ = parse_mdns_ptr(&good[..cut], 1);
            let _ = parse_netbios(&good[..cut], 1);
        }
        // Oversized label length, reserved label type, pointer past the end, absurd counts.
        for bad in [
            &[0u8, 1, 0x84, 0, 0, 1, 0, 1, 0, 0, 0, 0, 63, b'a'][..],
            &[0, 1, 0x84, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0x40, 0][..],
            &[0, 1, 0x84, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0xc0, 0xff][..],
            &[0, 1, 0x84, 0, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0][..],
        ] {
            assert_eq!(parse_mdns_ptr(bad, 1), None);
            assert_eq!(parse_netbios(bad, 1), None);
        }
    }

    #[test]
    fn name_length_is_capped() {
        let mut m = vec![0u8; 12];
        for _ in 0..10 {
            push_label(&mut m, &[b'a'; 63]);
        }
        m.push(0);
        assert_eq!(read_name(&m, 12), None);
    }

    fn netbios_response(id: u16, entries: &[(&str, u8, u16)]) -> Vec<u8> {
        let q = netbios_query(Ipv4Addr::UNSPECIFIED, id);
        let qname_end = q.len() - 4;
        let mut r = Vec::new();
        r.extend_from_slice(&id.to_be_bytes());
        r.extend_from_slice(&[0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0]); // QD=0 AN=1
        r.extend_from_slice(&q[12..qname_end]);
        r.extend_from_slice(&TYPE_NBSTAT.to_be_bytes());
        r.extend_from_slice(&[0, 1, 0, 0, 0, 0]);
        let mut rdata = vec![u8::try_from(entries.len()).expect("few")];
        for (name, suffix, flags) in entries {
            let mut n = [b' '; 15];
            n[..name.len()].copy_from_slice(name.as_bytes());
            rdata.extend_from_slice(&n);
            rdata.push(*suffix);
            rdata.extend_from_slice(&flags.to_be_bytes());
        }
        rdata.extend_from_slice(&[0u8; 6]); // unit id
        r.extend_from_slice(&u16::try_from(rdata.len()).expect("small").to_be_bytes());
        r.extend_from_slice(&rdata);
        r
    }

    #[test]
    fn netbios_query_encodes_wildcard() {
        let q = netbios_query(Ipv4Addr::UNSPECIFIED, 9);
        assert_eq!(q[12], 32);
        assert_eq!(&q[13..15], b"CK"); // '*' = 0x2A -> 'C','K'
        assert!(q[15..45].iter().all(|&c| c == b'A'));
        assert_eq!(&q[q.len() - 4..], &[0, 0x21, 0, 1]);
    }

    #[test]
    fn netbios_picks_unique_workstation_name() {
        let r = netbios_response(5, &[("WORKGROUP", 0x00, 0x8400), ("RASPBERRYPI", 0x00, 0x0400), ("RASPBERRYPI", 0x20, 0x0400)]);
        assert_eq!(parse_netbios(&r, 5).as_deref(), Some("RASPBERRYPI"));
        assert_eq!(parse_netbios(&r, 6), None);
    }

    #[test]
    fn tidy_strips_home_suffixes_and_ips() {
        assert_eq!(tidy("raspberrypi.local."), "raspberrypi");
        assert_eq!(tidy("esp32-a1b2c3.fritz.box"), "esp32-a1b2c3");
        assert_eq!(tidy("printer.LAN"), "printer");
        assert_eq!(tidy("nas.example.com"), "nas.example.com");
        assert_eq!(tidy("192.168.1.9"), "");
        assert_eq!(tidy(".local"), ".local");
    }
}
