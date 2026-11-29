//! Reads pcap and pcapng files and writes them back with each frame rewritten.
//!
//! pcap headers are copied unchanged. pcapng blocks are rebuilt in their
//! section's byte order, keeping only options that hold no names, comments or
//! addresses. Blocks that hold names (name resolution, decryption secrets,
//! custom blocks) are dropped.

use std::fmt;
use std::io::{self, Read, Write};

use crate::key::Key;
use crate::packet::{Anonymiser, Link, Options};

/// No real frame or block is this big. A larger length means a broken file.
const MAX: usize = 64 << 20;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Stats {
    pub packets: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    /// Packets cut short at a header pcap-anon could not read.
    pub cut: u64,
    /// Packets whose payload was kept.
    pub payloads: u64,
    /// pcapng blocks dropped because they could hold names or secrets.
    pub dropped_blocks: u64,
    pub ipv4: usize,
    pub ipv6: usize,
    pub macs: usize,
    /// The input ended part way through a packet, which was left out.
    pub truncated: bool,
}

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Format(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => e.fmt(f),
            Error::Format(s) => f.write_str(s),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

fn bad<T>(s: impl Into<String>) -> Result<T, Error> {
    Err(Error::Format(s.into()))
}

/// Reads until `buf` is full or the input ends, and returns how much was read.
fn fill(r: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

#[derive(Clone, Copy)]
struct Order(bool);

impl Order {
    fn u16(self, b: &[u8]) -> u16 {
        let a = [b[0], b[1]];
        if self.0 {
            u16::from_le_bytes(a)
        } else {
            u16::from_be_bytes(a)
        }
    }
    fn u32(self, b: &[u8]) -> u32 {
        let a = [b[0], b[1], b[2], b[3]];
        if self.0 {
            u32::from_le_bytes(a)
        } else {
            u32::from_be_bytes(a)
        }
    }
    fn put32(self, out: &mut Vec<u8>, v: u32) {
        out.extend_from_slice(&if self.0 {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        });
    }
}

/// Anonymises a pcap or pcapng capture from `input` into `output`.
pub fn anonymise<R: Read, W: Write>(
    mut input: R,
    mut output: W,
    key: &Key,
    options: Options,
) -> Result<Stats, Error> {
    let mut anon = Anonymiser::new(key, options);
    let mut stats = Stats::default();
    let mut magic = [0u8; 4];
    if fill(&mut input, &mut magic)? < 4 {
        return bad("the input is empty or too short to be a capture");
    }
    match magic {
        [0x0a, 0x0d, 0x0d, 0x0a] => pcapng(&mut input, &mut output, &mut anon, &mut stats, magic)?,
        [0xd4, 0xc3, 0xb2, 0xa1] | [0x4d, 0x3c, 0xb2, 0xa1] => pcap(
            &mut input,
            &mut output,
            &mut anon,
            &mut stats,
            magic,
            Order(true),
        )?,
        [0xa1, 0xb2, 0xc3, 0xd4] | [0xa1, 0xb2, 0x3c, 0x4d] => pcap(
            &mut input,
            &mut output,
            &mut anon,
            &mut stats,
            magic,
            Order(false),
        )?,
        _ => return bad("the input is not a pcap or pcapng capture"),
    }
    output.flush()?;
    (stats.cut, stats.payloads) = (anon.cut, anon.payloads);
    (stats.ipv4, stats.ipv6, stats.macs) = anon.counts();
    Ok(stats)
}

fn link(link_type: u32) -> Result<Link, Error> {
    match Link::from_type(link_type) {
        Some(l) => Ok(l),
        None => bad(format!(
            "link type {link_type} is not supported; pcap-anon reads Ethernet, Linux cooked, BSD loopback and raw IP"
        )),
    }
}

fn pcap(
    r: &mut impl Read,
    w: &mut impl Write,
    anon: &mut Anonymiser,
    stats: &mut Stats,
    magic: [u8; 4],
    o: Order,
) -> Result<(), Error> {
    let mut head = [0u8; 24];
    head[..4].copy_from_slice(&magic);
    if fill(r, &mut head[4..])? < 20 {
        return bad("the pcap header is cut short");
    }
    // The top bits can hold the frame check sequence length.
    let link = link(o.u32(&head[20..]) & 0xffff)?;
    w.write_all(&head)?;
    let mut rec = [0u8; 16];
    let mut buf = Vec::new();
    loop {
        match fill(r, &mut rec)? {
            0 => return Ok(()),
            16 => {}
            _ => {
                stats.truncated = true;
                return Ok(());
            }
        }
        let len = o.u32(&rec[8..]) as usize;
        if len > MAX {
            return bad(format!(
                "packet {} says it is {len} bytes long; the file is broken",
                stats.packets + 1
            ));
        }
        buf.resize(len, 0);
        if fill(r, &mut buf)? < len {
            stats.truncated = true;
            return Ok(());
        }
        let keep = anon.frame(link, &mut buf);
        let mut out = Vec::with_capacity(16);
        out.extend_from_slice(&rec[..8]);
        o.put32(&mut out, keep as u32);
        out.extend_from_slice(&rec[12..]);
        w.write_all(&out)?;
        w.write_all(&buf[..keep])?;
        stats.packets += 1;
        stats.bytes_in += len as u64;
        stats.bytes_out += keep as u64;
    }
}

const SHB: [u8; 4] = [0x0a, 0x0d, 0x0d, 0x0a];

/// Copies the options in `b` whose codes are in `keep`, with an end marker if any were kept.
fn options(b: &[u8], o: Order, keep: &[u16], out: &mut Vec<u8>) {
    let mut p = 0;
    let mut any = false;
    while p + 4 <= b.len() {
        let (code, len) = (o.u16(&b[p..]), usize::from(o.u16(&b[p + 2..])));
        let end = p + 4 + len.next_multiple_of(4);
        if code == 0 || p + 4 + len > b.len() {
            break;
        }
        if keep.contains(&code) {
            out.extend_from_slice(&b[p..p + 4 + len]);
            out.resize(out.len() + (len.next_multiple_of(4) - len), 0);
            any = true;
        }
        p = end;
    }
    if any {
        out.extend_from_slice(&[0; 4]);
    }
}

/// A block: its type, then the body, wrapped in its total length.
fn block(o: Order, kind: u32, body: &[u8]) -> Vec<u8> {
    let len = (body.len() + 12) as u32;
    let mut out = Vec::with_capacity(body.len() + 12);
    o.put32(&mut out, kind);
    o.put32(&mut out, len);
    out.extend_from_slice(body);
    o.put32(&mut out, len);
    out
}

/// Interface details from an Interface Description Block.
struct Interface {
    link: Link,
    snap: u32,
}

/// One packet, written as an Enhanced Packet Block.
struct Packet<'a> {
    iface: u32,
    ts: [u32; 2],
    data: &'a mut [u8],
    orig: u32,
    opts: &'a [u8],
    keep_opts: &'a [u16],
}

fn epb(
    w: &mut impl Write,
    o: Order,
    anon: &mut Anonymiser,
    stats: &mut Stats,
    ifaces: &[Interface],
    p: Packet,
) -> Result<(), Error> {
    let Some(iface) = ifaces.get(p.iface as usize) else {
        return bad(format!(
            "a packet names interface {}, which the file never described",
            p.iface
        ));
    };
    let keep = anon.frame(iface.link, p.data);
    let mut body = Vec::with_capacity(keep + 32);
    o.put32(&mut body, p.iface);
    o.put32(&mut body, p.ts[0]);
    o.put32(&mut body, p.ts[1]);
    o.put32(&mut body, keep as u32);
    o.put32(&mut body, p.orig);
    body.extend_from_slice(&p.data[..keep]);
    body.resize(body.len().next_multiple_of(4), 0);
    options(p.opts, o, p.keep_opts, &mut body);
    w.write_all(&block(o, 6, &body))?;
    stats.packets += 1;
    stats.bytes_in += p.data.len() as u64;
    stats.bytes_out += keep as u64;
    Ok(())
}

fn pcapng(
    r: &mut impl Read,
    w: &mut impl Write,
    anon: &mut Anonymiser,
    stats: &mut Stats,
    magic: [u8; 4],
) -> Result<(), Error> {
    let mut order = None;
    let mut ifaces: Vec<Interface> = Vec::new();
    let mut head = [0u8; 8];
    head[..4].copy_from_slice(&magic);
    let mut have = 4;
    let mut buf = Vec::new();
    loop {
        let n = fill(r, &mut head[have..])?;
        if have + n == 0 {
            return Ok(());
        }
        if have + n < 8 {
            stats.truncated = true;
            return Ok(());
        }
        have = 0;
        let o = if head[..4] == SHB {
            // A new section; its byte-order magic sets the order.
            let mut bom = [0u8; 4];
            if fill(r, &mut bom)? < 4 {
                stats.truncated = true;
                return Ok(());
            }
            let o = match bom {
                [0x4d, 0x3c, 0x2b, 0x1a] => Order(true),
                [0x1a, 0x2b, 0x3c, 0x4d] => Order(false),
                _ => return bad("a pcapng section header has a bad byte-order mark"),
            };
            order = Some(o);
            buf.clear();
            buf.extend_from_slice(&bom);
            o
        } else {
            buf.clear();
            match order {
                Some(o) => o,
                None => return bad("the pcapng file does not start with a section header"),
            }
        };
        let kind = o.u32(&head);
        let total = o.u32(&head[4..]) as usize;
        if total < 12 + buf.len() || !total.is_multiple_of(4) || total > MAX {
            return bad(format!(
                "a pcapng block says it is {total} bytes long; the file is broken"
            ));
        }
        let start = buf.len();
        buf.resize(total - 8, 0);
        if fill(r, &mut buf[start..])? < total - 8 - start {
            stats.truncated = true;
            return Ok(());
        }
        let body = &mut buf[..total - 12];
        match kind {
            0x0a0d_0d0a => {
                if body.len() < 16 {
                    return bad("a pcapng section header is too short");
                }
                // Options (hardware, OS, application, comments) are dropped,
                // and the section length is left unknown.
                let mut out = body[..8].to_vec();
                out.extend_from_slice(&[0xff; 8]);
                w.write_all(&block(o, kind, &out))?;
                ifaces.clear();
            }
            1 => {
                if body.len() < 8 {
                    return bad("a pcapng interface block is too short");
                }
                let iface = Interface {
                    link: link(u32::from(o.u16(body)))?,
                    snap: o.u32(&body[4..]),
                };
                ifaces.push(iface);
                // Speeds, timestamp resolution and offset, and FCS length: not names or addresses.
                let mut out = body[..8].to_vec();
                options(&body[8..], o, &[8, 9, 13, 14, 16, 17], &mut out);
                w.write_all(&block(o, kind, &out))?;
            }
            6 => {
                if body.len() < 20 {
                    return bad("a pcapng packet block is too short");
                }
                let (iface, ts, cap, orig) = (
                    o.u32(body),
                    [o.u32(&body[4..]), o.u32(&body[8..])],
                    o.u32(&body[12..]) as usize,
                    o.u32(&body[16..]),
                );
                let end = 20usize.saturating_add(cap.next_multiple_of(4));
                if 20 + cap > body.len() {
                    return bad("a pcapng packet is longer than its block");
                }
                let (data, opts) = body.split_at_mut(end.min(body.len()));
                let p = Packet {
                    iface,
                    ts,
                    data: &mut data[20..20 + cap],
                    orig,
                    opts,
                    keep_opts: &[2, 4, 6],
                };
                epb(w, o, anon, stats, &ifaces, p)?;
            }
            3 => {
                if body.len() < 4 {
                    return bad("a pcapng simple packet block is too short");
                }
                let orig = o.u32(body);
                let snap = ifaces.first().map_or(0, |i| i.snap);
                let mut cap = (orig as usize).min(body.len() - 4);
                if snap > 0 {
                    cap = cap.min(snap as usize);
                }
                let p = Packet {
                    iface: 0,
                    ts: [0, 0],
                    data: &mut body[4..4 + cap],
                    orig,
                    opts: &[],
                    keep_opts: &[],
                };
                epb(w, o, anon, stats, &ifaces, p)?;
            }
            2 => {
                if body.len() < 20 {
                    return bad("a pcapng packet block is too short");
                }
                let (iface, ts, cap, orig) = (
                    u32::from(o.u16(body)),
                    [o.u32(&body[4..]), o.u32(&body[8..])],
                    o.u32(&body[12..]) as usize,
                    o.u32(&body[16..]),
                );
                if 20 + cap > body.len() {
                    return bad("a pcapng packet is longer than its block");
                }
                let end = (20 + cap.next_multiple_of(4)).min(body.len());
                let (data, opts) = body.split_at_mut(end);
                let p = Packet {
                    iface,
                    ts,
                    data: &mut data[20..20 + cap],
                    orig,
                    opts,
                    keep_opts: &[2],
                };
                epb(w, o, anon, stats, &ifaces, p)?;
            }
            5 => {
                if body.len() < 12 {
                    return bad("a pcapng statistics block is too short");
                }
                // Counters and times only; the comment is dropped.
                let mut out = body[..12].to_vec();
                options(&body[12..], o, &[2, 3, 4, 5, 6, 7, 8], &mut out);
                w.write_all(&block(o, kind, &out))?;
            }
            _ => stats.dropped_blocks += 1,
        }
    }
}
