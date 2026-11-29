//! Internet checksums, updated for the bytes that changed (RFC 1624).
//!
//! Updating rather than recomputing keeps a checksum that was wrong in the
//! capture wrong by the same amount, and works when the packet was cut short.

/// The ones' complement sums of the old and new bytes in a checksummed range.
#[derive(Default, Clone, Copy)]
pub struct Delta {
    old: u64,
    new: u64,
}

/// The sum of `b` as big-endian 16-bit words. `odd` is set when `b` starts at
/// an odd offset from the start of the checksummed data.
pub fn sum(b: &[u8], odd: bool) -> u64 {
    let mut s = 0u64;
    let mut high = !odd;
    for &x in b {
        s += if high {
            u64::from(x) << 8
        } else {
            u64::from(x)
        };
        high = !high;
    }
    s
}

fn fold(mut s: u64) -> u16 {
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    s as u16
}

impl Delta {
    pub fn add(&mut self, old: &[u8], new: &[u8], odd: bool) {
        self.old += sum(old, odd);
        self.new += sum(new, odd);
    }

    /// Updates the checksum at `b[at..at + 2]`, if it was captured. A zero UDP
    /// checksum means none was sent, so it stays zero.
    pub fn apply(&self, b: &mut [u8], at: usize, udp: bool) {
        let Some(field) = b.get_mut(at..at + 2) else {
            return;
        };
        let (old, new) = (fold(self.old), fold(self.new));
        if old == new {
            return;
        }
        let ck = u16::from_be_bytes([field[0], field[1]]);
        if udp && ck == 0 {
            return;
        }
        let mut out = !fold(u64::from(!ck) + u64::from(!old) + u64::from(new));
        if udp && out == 0 {
            out = 0xffff;
        }
        field.copy_from_slice(&out.to_be_bytes());
    }
}

#[cfg(test)]
/// The checksum of `b` from scratch, for tests.
pub fn full(b: &[u8]) -> u16 {
    !fold(sum(b, false))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn update_matches_recompute() {
        let mut x = 0x2545_f491_4f6c_dd1d_u64;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for _ in 0..5000 {
            let len = 2 + (next() % 60) as usize;
            let mut b: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            let at = (next() % (len as u64 / 2)) as usize * 2;
            b[at] = 0;
            b[at + 1] = 0;
            let ck = full(&b);
            b[at..at + 2].copy_from_slice(&ck.to_be_bytes());
            // Change a run of bytes outside the checksum field, at any offset.
            let start = (next() % len as u64) as usize;
            let end = (start + 1 + (next() % 8) as usize).min(len);
            if (start..end).contains(&at) || (start..end).contains(&(at + 1)) {
                continue;
            }
            let old = b[start..end].to_vec();
            for v in &mut b[start..end] {
                *v = next() as u8;
            }
            let mut d = Delta::default();
            d.add(&old, &b[start..end], start % 2 == 1);
            d.apply(&mut b, at, false);
            assert_eq!(fold(sum(&b, false)), 0xffff, "the checksum still verifies");
        }
    }

    #[test]
    fn zero_udp_checksum_stays() {
        let mut b = vec![1, 2, 0, 0];
        let mut d = Delta::default();
        d.add(&[1, 2], &[3, 4], false);
        d.apply(&mut b, 2, true);
        assert_eq!(&b[2..], &[0, 0]);
    }
}
