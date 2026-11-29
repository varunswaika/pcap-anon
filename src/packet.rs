//! Rewrites the addresses in one captured frame, in place.
//!
//! Every header is read before it is passed on. Bytes that cannot be read,
//! such as an unknown protocol or an address cut off by the snap length, are
//! cut from the frame rather than copied, so nothing reaches the output
//! unread except transport payloads, and `--headers-only` cuts those too.
//! Checksums are updated for what changed.

use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};

use aes::Aes128;
use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};

use crate::checksum::Delta;
use crate::cryptopan::CryptoPan;
use crate::key::Key;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// Cut each packet after its transport header.
    pub headers_only: bool,
    /// Leave MAC addresses as they are.
    pub keep_macs: bool,
}

/// The link layers pcap-anon reads. A capture with any other is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Link {
    Ethernet,
    /// BSD loopback: a 4-byte address family.
    Null,
    Raw,
    Ipv4,
    Ipv6,
    LinuxSll,
    LinuxSll2,
}

impl Link {
    pub fn from_type(link_type: u32) -> Option<Link> {
        Some(match link_type {
            1 => Link::Ethernet,
            0 | 108 => Link::Null,
            101 => Link::Raw,
            228 => Link::Ipv4,
            229 => Link::Ipv6,
            113 => Link::LinuxSll,
            276 => Link::LinuxSll2,
            _ => return None,
        })
    }
}

/// The frame is cut to `at` bytes. `quiet` cuts (payloads, trailers) are not
/// counted as cuts in the stats.
#[derive(Clone, Copy, Debug)]
struct Stop {
    at: usize,
    quiet: bool,
}

type Step = Result<(), Stop>;

fn cut(at: usize) -> Step {
    Err(Stop { at, quiet: false })
}

/// Cuts at `at` unless `n` bytes from there were captured.
fn need(b: &[u8], at: usize, n: usize) -> Step {
    if at.checked_add(n).is_some_and(|end| end <= b.len()) {
        Ok(())
    } else {
        cut(at.min(b.len()))
    }
}

fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

/// Bytes after the end of a datagram: Ethernet padding, a frame check
/// sequence or a trailer. Zero padding stays; anything else is cut.
fn trailer(b: &[u8], end: usize) -> Step {
    if b.get(end..).is_some_and(|t| t.iter().any(|&x| x != 0)) {
        Err(Stop {
            at: end,
            quiet: true,
        })
    } else {
        Ok(())
    }
}

fn mask(addr: u128, bits: u32) -> u128 {
    addr & !u128::MAX.checked_shr(bits).unwrap_or(0)
}

/// A fast hash for the address maps. The input is the user's own capture.
#[derive(Default)]
struct Fx(u64);

impl Hasher for Fx {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.write_u64(u64::from(b));
        }
    }
    fn write_u32(&mut self, i: u32) {
        self.write_u64(u64::from(i));
    }
    fn write_u64(&mut self, i: u64) {
        self.0 = (self.0.rotate_left(5) ^ i).wrapping_mul(0x51_7c_c1_b7_27_22_0a_95);
    }
    fn write_u128(&mut self, i: u128) {
        self.write_u64(i as u64);
        self.write_u64((i >> 64) as u64);
    }
}

type Map<K, V> = HashMap<K, V, BuildHasherDefault<Fx>>;

/// Addresses that name no host stay as they are: unspecified, loopback and
/// limited broadcast. An address whose image is one of them walks on to the
/// next image, so the map stays one to one.
const KEEP4: [u32; 3] = [0, 0x7f00_0001, 0xffff_ffff];
const KEEP6: [u128; 2] = [0, 1];

pub struct Anonymiser {
    pan: CryptoPan,
    mac_aes: Aes128,
    v4: Map<u32, u32>,
    v6: Map<u128, u128>,
    macs: Map<[u8; 6], [u8; 6]>,
    options: Options,
    pub(crate) cut: u64,
    pub(crate) payloads: u64,
    payload_seen: bool,
}

impl Anonymiser {
    pub fn new(key: &Key, options: Options) -> Self {
        let pan = CryptoPan::new(&key.0);
        // MACs use a second AES key made from the first, so the maps are independent.
        let first = Aes128::new(&Array::from(
            <[u8; 16]>::try_from(&key.0[..16]).expect("16 bytes"),
        ));
        let mut derived = Array::from(*b"pcap-anon MAC v1");
        first.encrypt_block(&mut derived);
        Anonymiser {
            pan,
            mac_aes: Aes128::new(&derived),
            v4: Map::default(),
            v6: Map::default(),
            macs: Map::default(),
            options,
            cut: 0,
            payloads: 0,
            payload_seen: false,
        }
    }

    pub fn map_v4(&mut self, addr: [u8; 4]) -> [u8; 4] {
        let a = u32::from_be_bytes(addr);
        if KEEP4.contains(&a) {
            return addr;
        }
        let pan = &self.pan;
        let out = *self.v4.entry(a).or_insert_with(|| {
            let mut x = pan.v4(a);
            while KEEP4.contains(&x) {
                x = pan.v4(x);
            }
            x
        });
        out.to_be_bytes()
    }

    pub fn map_v6(&mut self, addr: [u8; 16]) -> [u8; 16] {
        let a = u128::from_be_bytes(addr);
        if KEEP6.contains(&a) {
            return addr;
        }
        let pan = &self.pan;
        let out = *self.v6.entry(a).or_insert_with(|| {
            let mut x = pan.v6(a);
            while KEEP6.contains(&x) {
                x = pan.v6(x);
            }
            x
        });
        out.to_be_bytes()
    }

    /// A unicast MAC becomes a keyed, locally administered one. Group MACs
    /// (broadcast, multicast) and the all-zero MAC stay.
    pub fn map_mac(&mut self, mac: [u8; 6]) -> [u8; 6] {
        if self.options.keep_macs || mac == [0; 6] || mac[0] & 1 == 1 {
            return mac;
        }
        let aes = &self.mac_aes;
        *self.macs.entry(mac).or_insert_with(|| {
            let mut block = [0u8; 16];
            block[..6].copy_from_slice(&mac);
            let mut block = Array::from(block);
            aes.encrypt_block(&mut block);
            let mut out = [0u8; 6];
            out.copy_from_slice(&block[..6]);
            out[0] = (out[0] & 0xfc) | 0x02;
            out
        })
    }

    /// Distinct IPv4 addresses, IPv6 addresses and MACs rewritten so far.
    pub fn counts(&self) -> (usize, usize, usize) {
        (self.v4.len(), self.v6.len(), self.macs.len())
    }

    /// Rewrites one frame in place and returns how many of its bytes to keep.
    pub fn frame(&mut self, link: Link, b: &mut [u8]) -> usize {
        self.payload_seen = false;
        let r = match link {
            Link::Ethernet => self.ethernet(b),
            Link::Null => self.null(b),
            Link::Raw => match b.first().map(|v| v >> 4) {
                Some(4) => self.ip4(b, 0, 0, true),
                Some(6) => self.ip6(b, 0, 0, true),
                _ => cut(0),
            },
            Link::Ipv4 => self.ip4(b, 0, 0, true),
            Link::Ipv6 => self.ip6(b, 0, 0, true),
            Link::LinuxSll => self.sll(b),
            Link::LinuxSll2 => self.sll2(b),
        };
        if self.payload_seen {
            self.payloads += 1;
        }
        match r {
            Ok(()) => b.len(),
            Err(stop) => {
                if !stop.quiet && stop.at < b.len() {
                    self.cut += 1;
                }
                stop.at
            }
        }
    }

    fn payload(&mut self, b: &[u8], at: usize) -> Step {
        if at >= b.len() {
            return Ok(());
        }
        if self.options.headers_only {
            return Err(Stop { at, quiet: true });
        }
        self.payload_seen = true;
        Ok(())
    }

    fn swap4(&mut self, b: &mut [u8], at: usize) -> ([u8; 4], [u8; 4]) {
        let old: [u8; 4] = b[at..at + 4].try_into().expect("4 bytes");
        let new = self.map_v4(old);
        b[at..at + 4].copy_from_slice(&new);
        (old, new)
    }

    fn swap6(&mut self, b: &mut [u8], at: usize) -> ([u8; 16], [u8; 16]) {
        let old: [u8; 16] = b[at..at + 16].try_into().expect("16 bytes");
        let new = self.map_v6(old);
        b[at..at + 16].copy_from_slice(&new);
        (old, new)
    }

    fn swap_mac(&mut self, b: &mut [u8], at: usize) {
        let old: [u8; 6] = b[at..at + 6].try_into().expect("6 bytes");
        let new = self.map_mac(old);
        b[at..at + 6].copy_from_slice(&new);
    }

    /// A prefix of `n` bytes with `bits` significant bits, as in a router
    /// advertisement or a DNS client subnet: mapped, then masked.
    fn swap_prefix(&mut self, b: &mut [u8], at: usize, n: usize, bits: u8, v6: bool) {
        if v6 {
            let mut a = [0u8; 16];
            a[..n].copy_from_slice(&b[at..at + n]);
            let m = mask(
                u128::from_be_bytes(self.map_v6(a)),
                u32::from(bits).min(128),
            );
            b[at..at + n].copy_from_slice(&m.to_be_bytes()[..n]);
        } else {
            let mut a = [0u8; 4];
            a[..n].copy_from_slice(&b[at..at + n]);
            let m = mask(
                u128::from(u32::from_be_bytes(self.map_v4(a))) << 96,
                u32::from(bits).min(32),
            );
            b[at..at + n].copy_from_slice(&((m >> 96) as u32).to_be_bytes()[..n]);
        }
    }

    // Link layers.

    fn ethernet(&mut self, b: &mut [u8]) -> Step {
        need(b, 0, 6)?;
        self.swap_mac(b, 0);
        need(b, 6, 6)?;
        self.swap_mac(b, 6);
        need(b, 12, 2)?;
        let (mut kind, mut at) = (be16(b, 12), 14);
        for _ in 0..4 {
            if !matches!(kind, 0x8100 | 0x88a8 | 0x9100) {
                break;
            }
            need(b, at + 2, 2)?;
            kind = be16(b, at + 2);
            at += 4;
        }
        let r = self.ethertype(b, kind, at);
        // A multicast MAC carries the low bits of its group address.
        let kept = r.err().map_or(b.len(), |s| s.at);
        let group4 = b[..3] == [0x01, 0x00, 0x5e] && b[3] & 0x80 == 0;
        if group4 {
            if kind == 0x0800 && kept >= at + 20 {
                let d = [b[at + 17] & 0x7f, b[at + 18], b[at + 19]];
                b[3..6].copy_from_slice(&d);
            } else {
                b[3..6].fill(0);
            }
        } else if b[..2] == [0x33, 0x33] {
            if kind == 0x86dd && kept >= at + 40 {
                let d: [u8; 4] = b[at + 36..at + 40].try_into().expect("4 bytes");
                b[2..6].copy_from_slice(&d);
            } else {
                b[2..6].fill(0);
            }
        }
        r
    }

    fn ethertype(&mut self, b: &mut [u8], kind: u16, at: usize) -> Step {
        match kind {
            0x0800 => self.ip4(b, at, 0, true),
            0x86dd => self.ip6(b, at, 0, true),
            0x0806 => self.arp(b, at),
            _ => cut(at),
        }
    }

    fn null(&mut self, b: &mut [u8]) -> Step {
        need(b, 0, 4)?;
        let family = [b[0], b[1], b[2], b[3]];
        let f = [u32::from_le_bytes(family), u32::from_be_bytes(family)];
        if f.contains(&2) {
            self.ip4(b, 4, 0, true)
        } else if f.iter().any(|x| matches!(x, 10 | 24 | 28 | 30)) {
            self.ip6(b, 4, 0, true)
        } else {
            cut(4)
        }
    }

    /// The sender's link-layer address in a Linux cooked header.
    fn link_addr(&mut self, b: &mut [u8], at: usize, hatype: u16, len: usize) {
        if hatype == 1 && len == 6 {
            self.swap_mac(b, at);
        } else {
            b[at..at + 8].fill(0);
        }
    }

    fn sll(&mut self, b: &mut [u8]) -> Step {
        need(b, 0, 16)?;
        let (hatype, len) = (be16(b, 2), usize::from(be16(b, 4)));
        self.link_addr(b, 6, hatype, len);
        let kind = be16(b, 14);
        self.ethertype(b, kind, 16)
    }

    fn sll2(&mut self, b: &mut [u8]) -> Step {
        need(b, 0, 20)?;
        let (hatype, len) = (be16(b, 8), usize::from(b[11]));
        self.link_addr(b, 12, hatype, len);
        let kind = be16(b, 0);
        self.ethertype(b, kind, 20)
    }

    fn arp(&mut self, b: &mut [u8], at: usize) -> Step {
        need(b, at, 8)?;
        if be16(b, at + 2) != 0x0800 || b[at + 4] != 6 || b[at + 5] != 4 {
            return cut(at + 8);
        }
        need(b, at + 8, 6)?;
        self.swap_mac(b, at + 8);
        need(b, at + 14, 4)?;
        self.swap4(b, at + 14);
        need(b, at + 18, 6)?;
        self.swap_mac(b, at + 18);
        need(b, at + 24, 4)?;
        self.swap4(b, at + 24);
        trailer(b, at + 28)
    }

    // IPv4.

    fn ip4(&mut self, b: &mut [u8], at: usize, depth: u8, top: bool) -> Step {
        need(b, at, 20)?;
        if b[at] >> 4 != 4 || depth > 8 {
            return cut(at);
        }
        let hl = usize::from(b[at] & 15) * 4;
        if hl < 20 {
            return cut(at);
        }
        let mut hdr = Delta::default();
        let src = self.swap4(b, at + 12);
        let dst = self.swap4(b, at + 16);
        hdr.add(&src.0, &src.1, false);
        hdr.add(&dst.0, &dst.1, false);
        let mut final_dst = dst;
        if hl > 20 {
            if need(b, at, hl).is_err() {
                hdr.apply(b, at + 10, false);
                return cut(at + 20);
            }
            if let Some(f) = self.ip4_options(b, at, hl, &mut hdr) {
                final_dst = f;
            }
        }
        hdr.apply(b, at + 10, false);
        let mut pseudo = Delta::default();
        pseudo.add(&src.0, &src.1, false);
        pseudo.add(&final_dst.0, &final_dst.1, false);

        let total = usize::from(be16(b, at + 2));
        let end = if top && total >= hl {
            (at + total).min(b.len())
        } else {
            b.len()
        };
        let proto = b[at + 9];
        let first = be16(b, at + 6) & 0x1fff == 0;
        let inner = &mut b[..end];
        if first {
            self.upper(inner, proto, at + hl, depth, false, &pseudo)?;
        } else {
            self.fragment(inner, proto, at + hl)?;
        }
        if top { trailer(b, end) } else { Ok(()) }
    }

    /// Rewrites the addresses in IPv4 options. Returns the final destination
    /// of a source route still in progress, which the transport checksum uses.
    fn ip4_options(
        &mut self,
        b: &mut [u8],
        at: usize,
        hl: usize,
        d: &mut Delta,
    ) -> Option<([u8; 4], [u8; 4])> {
        let end = at + hl;
        let mut o = at + 20;
        let mut fin = None;
        while o < end {
            match b[o] {
                0 => break,
                1 => {
                    o += 1;
                    continue;
                }
                _ => {}
            }
            let l = if o + 1 < end {
                usize::from(b[o + 1])
            } else {
                0
            };
            if l < 2 || o + l > end {
                // A broken option list: blank the rest.
                let old = b[o..end].to_vec();
                b[o..end].fill(0);
                d.add(&old, &b[o..end], (o - at) % 2 == 1);
                break;
            }
            let t = b[o];
            let step = match t {
                7 | 131 | 137 if l >= 3 => Some((o + 3, 4)),
                68 if l >= 4 && matches!(b[o + 3] & 15, 1 | 3) => Some((o + 4, 8)),
                _ => None,
            };
            if let Some((mut a, stride)) = step {
                let mut last = None;
                while a + 4 <= o + l {
                    let pair = self.swap4(b, a);
                    d.add(&pair.0, &pair.1, (a - at) % 2 == 1);
                    last = Some(pair);
                    a += stride;
                }
                // Loose or strict source routing with hops left.
                if matches!(t, 131 | 137) && usize::from(b[o + 2]) <= l {
                    fin = last.or(fin);
                }
            }
            o += l;
        }
        fin
    }

    fn fragment(&mut self, b: &[u8], proto: u8, at: usize) -> Step {
        if matches!(proto, 6 | 17 | 50 | 132) {
            self.payload(b, at)
        } else {
            cut(at)
        }
    }

    fn upper(
        &mut self,
        b: &mut [u8],
        proto: u8,
        at: usize,
        depth: u8,
        v6: bool,
        pseudo: &Delta,
    ) -> Step {
        match proto {
            6 => self.tcp(b, at, pseudo),
            17 => self.udp(b, at, pseudo),
            1 if !v6 => self.icmp4(b, at, depth),
            2 if !v6 => self.igmp(b, at),
            58 if v6 => self.icmp6(b, at, depth, pseudo),
            4 => self.ip4(b, at, depth + 1, false),
            41 => self.ip6(b, at, depth + 1, false),
            // ESP: an SPI and a sequence number, then encrypted bytes.
            50 => need(b, at, 8).and_then(|()| self.payload(b, at + 8)),
            // SCTP: ports, tag and a CRC that does not cover addresses.
            132 => need(b, at, 12).and_then(|()| self.payload(b, at + 12)),
            _ => cut(at),
        }
    }

    // Transport.

    fn tcp(&mut self, b: &mut [u8], at: usize, pseudo: &Delta) -> Step {
        let mut d = *pseudo;
        if b.len() < at + 13 {
            d.apply(b, at + 16, false);
            return Ok(());
        }
        let doff = usize::from(b[at + 12] >> 4) * 4;
        let r = if doff > 20 {
            self.tcp_options(b, at, doff, &mut d)
        } else {
            Ok(())
        };
        d.apply(b, at + 16, false);
        r?;
        self.payload(b, at + doff.max(20))
    }

    /// MPTCP's ADD_ADDR option carries an address.
    fn tcp_options(&mut self, b: &mut [u8], at: usize, doff: usize, d: &mut Delta) -> Step {
        let end = (at + doff).min(b.len());
        let mut o = at + 20;
        while o < end {
            match b[o] {
                0 => break,
                1 => {
                    o += 1;
                    continue;
                }
                _ => {}
            }
            if o + 1 >= end {
                break;
            }
            let l = usize::from(b[o + 1]);
            if l < 2 {
                break;
            }
            if b[o] == 30 && o + 2 < end && b[o + 2] >> 4 == 3 {
                let n = match l {
                    8 | 10 | 16 | 18 => 4,
                    20 | 22 | 28 | 30 => 16,
                    _ => 0,
                };
                if n > 0 {
                    need(b, o + 4, n)?;
                    let odd = (o + 4 - at) % 2 == 1;
                    if n == 4 {
                        let p = self.swap4(b, o + 4);
                        d.add(&p.0, &p.1, odd);
                    } else {
                        let p = self.swap6(b, o + 4);
                        d.add(&p.0, &p.1, odd);
                    }
                }
            }
            o += l;
        }
        Ok(())
    }

    fn udp(&mut self, b: &mut [u8], at: usize, pseudo: &Delta) -> Step {
        let mut d = *pseudo;
        if b.len() < at + 8 {
            d.apply(b, at + 6, true);
            return Ok(());
        }
        let len = usize::from(be16(b, at + 4));
        let end = if len >= 8 {
            (at + len).min(b.len())
        } else {
            b.len()
        };
        let (sp, dp) = (be16(b, at), be16(b, at + 2));
        let p = at + 8;
        let mut r = Ok(());
        if !self.options.headers_only && p < end {
            let dns = [53, 5353, 5355].iter().any(|&x| sp == x || dp == x);
            let dhcp = matches!(sp, 67 | 68) || matches!(dp, 67 | 68);
            if dns || dhcp {
                let old = b[p..end].to_vec();
                r = if dns {
                    self.dns(&mut b[..end], p)
                } else {
                    self.dhcp(&mut b[..end], p)
                };
                d.add(&old, &b[p..end], false);
            }
        }
        d.apply(b, at + 6, true);
        r?;
        self.payload(&b[..end], p)
    }

    // ICMP and IGMP: the checksum covers the whole message, so it is updated
    // from a copy taken before the rewrite.

    fn icmp4(&mut self, b: &mut [u8], at: usize, depth: u8) -> Step {
        if b.len() < at + 4 {
            return Ok(());
        }
        let old = b[at..].to_vec();
        let r = match b[at] {
            0 | 8 | 13..=18 => self.payload(b, at + 8),
            3 | 4 | 11 | 12 => self.ip4(b, at + 8, depth + 1, false),
            5 => match need(b, at + 4, 4) {
                Ok(()) => {
                    self.swap4(b, at + 4);
                    self.ip4(b, at + 8, depth + 1, false)
                }
                stop => stop,
            },
            9 => self.router_advert(b, at),
            10 => Ok(()),
            _ => cut(at + 4),
        };
        let mut d = Delta::default();
        d.add(&old, &b[at..], false);
        d.apply(b, at + 2, false);
        r
    }

    fn router_advert(&mut self, b: &mut [u8], at: usize) -> Step {
        need(b, at, 8)?;
        let (n, size) = (usize::from(b[at + 4]), usize::from(b[at + 5]) * 4);
        if size < 4 {
            return cut(at + 8);
        }
        for i in 0..n {
            let e = at + 8 + i * size;
            need(b, e, 4)?;
            self.swap4(b, e);
        }
        Ok(())
    }

    fn igmp(&mut self, b: &mut [u8], at: usize) -> Step {
        if b.len() < at + 4 {
            return Ok(());
        }
        let old = b[at..].to_vec();
        let r = self.igmp_body(b, at);
        let mut d = Delta::default();
        d.add(&old, &b[at..], false);
        d.apply(b, at + 2, false);
        r
    }

    fn igmp_body(&mut self, b: &mut [u8], at: usize) -> Step {
        match b[at] {
            0x11 | 0x12 | 0x16 | 0x17 => {
                need(b, at + 4, 4)?;
                self.swap4(b, at + 4);
                if b[at] == 0x11 && b.len() >= at + 12 {
                    for i in 0..usize::from(be16(b, at + 10)) {
                        need(b, at + 12 + 4 * i, 4)?;
                        self.swap4(b, at + 12 + 4 * i);
                    }
                }
                Ok(())
            }
            0x22 => {
                need(b, at, 8)?;
                let mut o = at + 8;
                for _ in 0..be16(b, at + 6) {
                    need(b, o, 8)?;
                    let (aux, sources) = (usize::from(b[o + 1]) * 4, be16(b, o + 2));
                    self.swap4(b, o + 4);
                    o += 8;
                    for _ in 0..sources {
                        need(b, o, 4)?;
                        self.swap4(b, o);
                        o += 4;
                    }
                    o += aux;
                }
                Ok(())
            }
            _ => cut(at + 4),
        }
    }

    // IPv6.

    fn ip6(&mut self, b: &mut [u8], at: usize, depth: u8, top: bool) -> Step {
        need(b, at, 40)?;
        if b[at] >> 4 != 6 || depth > 8 {
            return cut(at);
        }
        let src = self.swap6(b, at + 8);
        let dst = self.swap6(b, at + 24);
        let len = usize::from(be16(b, at + 4));
        let end = if top && len > 0 {
            (at + 40 + len).min(b.len())
        } else {
            b.len()
        };
        self.ip6_rest(&mut b[..end], at, depth, src, dst)?;
        if top { trailer(b, end) } else { Ok(()) }
    }

    fn ip6_rest(
        &mut self,
        b: &mut [u8],
        at: usize,
        depth: u8,
        src: ([u8; 16], [u8; 16]),
        dst: ([u8; 16], [u8; 16]),
    ) -> Step {
        let (mut psrc, mut pdst) = (src, dst);
        let mut nh = b[at + 6];
        let mut o = at + 40;
        for _ in 0..16 {
            match nh {
                0 | 60 | 51 => {
                    need(b, o, 2)?;
                    let l = if nh == 51 {
                        (usize::from(b[o + 1]) + 2) * 4
                    } else {
                        (usize::from(b[o + 1]) + 1) * 8
                    };
                    need(b, o, l)?;
                    if nh == 60
                        && let Some(home) = self.dest_options(b, o, l)
                    {
                        psrc = home;
                    }
                    nh = b[o];
                    o += l;
                }
                43 => {
                    need(b, o, 8)?;
                    let l = (usize::from(b[o + 1]) + 1) * 8;
                    need(b, o, l)?;
                    let (kind, left) = (b[o + 2], b[o + 3]);
                    let (first, count) = match kind {
                        0 => (o + 8, (l - 8) / 16),
                        2 if l >= 24 => (o + 8, 1),
                        4 => (o + 8, (usize::from(b[o + 4]) + 1).min((l - 8) / 16)),
                        _ => return cut(o),
                    };
                    let mut ends = None;
                    for i in 0..count {
                        let pair = self.swap6(b, first + 16 * i);
                        // The final destination: the last address, or the first of a segment list.
                        if i == 0 || kind != 4 {
                            ends = Some(pair);
                        }
                    }
                    if left > 0
                        && let Some(f) = ends
                    {
                        pdst = f;
                    }
                    nh = b[o];
                    o += l;
                }
                44 => {
                    need(b, o, 8)?;
                    let offset = be16(b, o + 2) >> 3;
                    nh = b[o];
                    o += 8;
                    if offset != 0 {
                        return self.fragment(b, nh, o);
                    }
                }
                _ => break,
            }
        }
        if matches!(nh, 0 | 60 | 43 | 44 | 51) {
            return cut(o);
        }
        let mut pseudo = Delta::default();
        pseudo.add(&psrc.0, &psrc.1, false);
        pseudo.add(&pdst.0, &pdst.1, false);
        if nh == 59 {
            return cut(o);
        }
        self.upper(b, nh, o, depth, true, &pseudo)
    }

    /// The Home Address option of Mobile IPv6 replaces the source in the
    /// transport checksum.
    fn dest_options(&mut self, b: &mut [u8], o: usize, l: usize) -> Option<([u8; 16], [u8; 16])> {
        let end = o + l;
        let mut p = o + 2;
        let mut home = None;
        while p < end {
            if b[p] == 0 {
                p += 1;
                continue;
            }
            if p + 1 >= end {
                break;
            }
            let ol = usize::from(b[p + 1]);
            if b[p] == 201 && ol == 16 && p + 18 <= end {
                home = Some(self.swap6(b, p + 2));
            }
            p += 2 + ol;
        }
        home
    }

    fn icmp6(&mut self, b: &mut [u8], at: usize, depth: u8, pseudo: &Delta) -> Step {
        if b.len() < at + 4 {
            return Ok(());
        }
        let old = b[at..].to_vec();
        let r = self.icmp6_body(b, at, depth);
        let mut d = *pseudo;
        d.add(&old, &b[at..], false);
        d.apply(b, at + 2, false);
        r
    }

    fn icmp6_body(&mut self, b: &mut [u8], at: usize, depth: u8) -> Step {
        match b[at] {
            1..=4 => self.ip6(b, at + 8, depth + 1, false),
            128 | 129 => self.payload(b, at + 8),
            // Multicast listener query, report and done.
            130..=132 => {
                need(b, at + 8, 16)?;
                self.swap6(b, at + 8);
                if b[at] == 130 && b.len() >= at + 28 {
                    for i in 0..usize::from(be16(b, at + 26)) {
                        need(b, at + 28 + 16 * i, 16)?;
                        self.swap6(b, at + 28 + 16 * i);
                    }
                }
                Ok(())
            }
            143 => {
                need(b, at, 8)?;
                let mut o = at + 8;
                for _ in 0..be16(b, at + 6) {
                    need(b, o, 20)?;
                    let (aux, sources) = (usize::from(b[o + 1]) * 4, be16(b, o + 2));
                    self.swap6(b, o + 4);
                    o += 20;
                    for _ in 0..sources {
                        need(b, o, 16)?;
                        self.swap6(b, o);
                        o += 16;
                    }
                    o += aux;
                }
                Ok(())
            }
            133 => self.nd_options(b, at + 8, depth),
            134 => self.nd_options(b, at + 16, depth),
            135 | 136 => {
                need(b, at + 8, 16)?;
                self.swap6(b, at + 8);
                self.nd_options(b, at + 24, depth)
            }
            137 => {
                need(b, at + 8, 32)?;
                self.swap6(b, at + 8);
                self.swap6(b, at + 24);
                self.nd_options(b, at + 40, depth)
            }
            _ => cut(at + 4),
        }
    }

    fn nd_options(&mut self, b: &mut [u8], mut o: usize, depth: u8) -> Step {
        while o < b.len() {
            need(b, o, 2)?;
            let l = usize::from(b[o + 1]) * 8;
            if l == 0 {
                return cut(o);
            }
            need(b, o, l)?;
            match b[o] {
                1 | 2 if l == 8 => self.swap_mac(b, o + 2),
                3 if l == 32 => self.swap_prefix(b, o + 16, 16, b[o + 2], true),
                4 => self.ip6(&mut b[..o + l], o + 8, depth + 1, false)?,
                5 | 14 | 31 => {}
                24 if l <= 24 => self.swap_prefix(b, o + 8, l - 8, b[o + 2], true),
                25 => {
                    let mut a = o + 8;
                    while a + 16 <= o + l {
                        self.swap6(b, a);
                        a += 16;
                    }
                }
                _ => b[o + 2..o + l].fill(0),
            }
            o += l;
        }
        Ok(())
    }

    // DNS and DHCP payloads, which carry addresses in well-known places.

    fn dns(&mut self, b: &mut [u8], p: usize) -> Step {
        if b.len() < p + 12 {
            return Ok(());
        }
        let questions = be16(b, p + 4);
        let records =
            u32::from(be16(b, p + 6)) + u32::from(be16(b, p + 8)) + u32::from(be16(b, p + 10));
        let mut o = p + 12;
        for _ in 0..questions {
            let Some(n) = skip_name(b, o) else {
                return Ok(());
            };
            o = n + 4;
        }
        for _ in 0..records {
            let Some(n) = skip_name(b, o) else {
                return Ok(());
            };
            if n + 10 > b.len() {
                return Ok(());
            }
            let (kind, len) = (be16(b, n), usize::from(be16(b, n + 8)));
            let r = n + 10;
            match (kind, len) {
                (1, 4) => {
                    need(b, r, 4)?;
                    self.swap4(b, r);
                }
                (28, 16) => {
                    need(b, r, 16)?;
                    self.swap6(b, r);
                }
                (41, _) => self.edns(b, r, r + len)?,
                (64 | 65, _) => self.svcb(b, r, r + len)?,
                _ => {}
            }
            o = r + len;
        }
        Ok(())
    }

    /// The EDNS client subnet option carries the client's address prefix.
    fn edns(&mut self, b: &mut [u8], mut o: usize, end: usize) -> Step {
        let end = end.min(b.len());
        while o + 4 <= end {
            let (code, l) = (be16(b, o), usize::from(be16(b, o + 2)));
            let v = o + 4;
            if code == 8 && l >= 4 {
                need(b, v, l)?;
                let (family, bits, n) = (be16(b, v), b[v + 2], l - 4);
                match family {
                    1 if n <= 4 => self.swap_prefix(b, v + 4, n, bits, false),
                    2 if n <= 16 => self.swap_prefix(b, v + 4, n, bits, true),
                    _ => b[v + 4..v + l].fill(0),
                }
            }
            o = v + l;
        }
        Ok(())
    }

    /// SVCB and HTTPS records give address hints.
    fn svcb(&mut self, b: &mut [u8], r: usize, end: usize) -> Step {
        let end = end.min(b.len());
        if r + 2 > end {
            return Ok(());
        }
        let Some(mut o) = skip_name(&b[..end], r + 2) else {
            return Ok(());
        };
        while o + 4 <= end {
            let (key, l) = (be16(b, o), usize::from(be16(b, o + 2)));
            let v = o + 4;
            match key {
                4 => {
                    need(b, v, l)?;
                    for i in 0..l / 4 {
                        self.swap4(b, v + 4 * i);
                    }
                }
                6 => {
                    need(b, v, l)?;
                    for i in 0..l / 16 {
                        self.swap6(b, v + 16 * i);
                    }
                }
                _ => {}
            }
            o = v + l;
        }
        Ok(())
    }

    fn dhcp(&mut self, b: &mut [u8], p: usize) -> Step {
        need(b, p, 236)?;
        for field in [12, 16, 20, 24] {
            self.swap4(b, p + field);
        }
        if b[p + 1] == 1 && b[p + 2] == 6 {
            self.swap_mac(b, p + 28);
        } else {
            b[p + 28..p + 44].fill(0);
        }
        if b.len() < p + 240 || b[p + 236..p + 240] != [99, 130, 83, 99] {
            return Ok(());
        }
        let mut o = p + 240;
        while o < b.len() {
            match b[o] {
                255 => break,
                0 => {
                    o += 1;
                    continue;
                }
                _ => {}
            }
            need(b, o, 2)?;
            let (code, l, v) = (b[o], usize::from(b[o + 1]), o + 2);
            need(b, v, l)?;
            match code {
                // Options that hold lists of addresses.
                3..=7
                | 9
                | 28
                | 32
                | 33
                | 41
                | 42
                | 44
                | 45
                | 48
                | 49
                | 50
                | 54
                | 65
                | 68..=76
                | 118 => {
                    for i in 0..l / 4 {
                        self.swap4(b, v + 4 * i);
                    }
                }
                61 if l == 7 && b[v] == 1 => self.swap_mac(b, v + 1),
                // Any other client identifier.
                61 => b[v..v + l].fill(0),
                // Relay agent information: sub-options, each blanked.
                82 => {
                    let mut s = v;
                    while s < v + l {
                        if s + 2 > v + l || s + 2 + usize::from(b[s + 1]) > v + l {
                            return cut(s);
                        }
                        let n = usize::from(b[s + 1]);
                        b[s + 2..s + 2 + n].fill(0);
                        s += 2 + n;
                    }
                }
                // Classless static routes: a width, the prefix's bytes, a router.
                121 | 249 => {
                    let mut s = v;
                    while s < v + l {
                        let bits = b[s];
                        let n = usize::from(bits).div_ceil(8);
                        if bits > 32 || s + 1 + n + 4 > v + l {
                            return cut(s);
                        }
                        self.swap_prefix(b, s + 1, n, bits, false);
                        self.swap4(b, s + 1 + n);
                        s += 1 + n + 4;
                    }
                }
                _ => {}
            }
            o = v + l;
        }
        Ok(())
    }
}

/// The offset just past a DNS name, or None if it runs off the end.
fn skip_name(b: &[u8], mut o: usize) -> Option<usize> {
    for _ in 0..128 {
        let l = *b.get(o)?;
        match l & 0xc0 {
            0 if l == 0 => return Some(o + 1),
            0 => o += 1 + usize::from(l),
            0xc0 => return (o + 2 <= b.len()).then_some(o + 2),
            _ => return None,
        }
    }
    None
}
