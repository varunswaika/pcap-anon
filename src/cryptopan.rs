//! Crypto-PAn: prefix-preserving address anonymisation.
//!
//! From Xu, Fan, Ammar and Moon, "Prefix-preserving IP address anonymization"
//! (ICNP 2002). Bit `i` of an address is flipped or kept by a pseudo-random
//! function of bits `0..i`, so two addresses that share their first `n` bits
//! still share exactly `n` bits afterwards. The function is AES-128: the first
//! 16 bytes of the key are the AES key, and the AES encryption of the last 16
//! bytes pads each block. This matches the reference implementation bit for
//! bit (see the tests).

use aes::Aes128;
use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};

pub struct CryptoPan {
    aes: Aes128,
    pad: u128,
}

impl CryptoPan {
    pub fn new(key: &[u8; 32]) -> Self {
        let aes = Aes128::new(&Array::from(
            <[u8; 16]>::try_from(&key[..16]).expect("16 bytes"),
        ));
        let mut pad = Array::from(<[u8; 16]>::try_from(&key[16..]).expect("16 bytes"));
        aes.encrypt_block(&mut pad);
        CryptoPan {
            aes,
            pad: u128::from_be_bytes(pad.into()),
        }
    }

    /// The flip bits for the first `n` bits of `addr`, which is left-aligned in 128 bits.
    fn flips(&self, addr: u128, n: usize) -> u128 {
        let mut blocks = [Array::from([0u8; 16]); 128];
        for (pos, block) in blocks.iter_mut().take(n).enumerate() {
            // The first `pos` bits of the address, then the pad.
            let keep = u128::MAX.checked_shr(pos as u32).unwrap_or(0);
            *block = Array::from(((addr & !keep) | (self.pad & keep)).to_be_bytes());
        }
        self.aes.encrypt_blocks(&mut blocks[..n]);
        blocks[..n]
            .iter()
            .fold(0, |out, b| (out << 1) | u128::from(b[0] >> 7))
    }

    pub fn v4(&self, addr: u32) -> u32 {
        addr ^ self.flips(u128::from(addr) << 96, 32) as u32
    }

    pub fn v6(&self, addr: u128) -> u128 {
        addr ^ self.flips(addr, 128)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    const KEY: [u8; 32] = [
        21, 34, 23, 141, 51, 164, 207, 128, 19, 10, 91, 22, 73, 144, 125, 16, 216, 152, 143, 131,
        121, 121, 101, 39, 98, 87, 76, 45, 42, 132, 34, 2,
    ];

    /// The 100 addresses in sample_trace_raw.dat and sample_trace_sanitized.dat,
    /// from the reference implementation by Jinliang Fan.
    #[test]
    fn reference_trace() {
        let raw = include_str!("../tests/vectors/sample_trace_raw.dat");
        let anon = include_str!("../tests/vectors/sample_trace_sanitized.dat");
        let cp = CryptoPan::new(&KEY);
        let ip = |line: &str| {
            line.split('\t')
                .nth(2)
                .unwrap()
                .trim()
                .parse::<Ipv4Addr>()
                .unwrap()
        };
        let mut n = 0;
        for (r, a) in raw.lines().zip(anon.lines()) {
            assert_eq!(Ipv4Addr::from(cp.v4(ip(r).into())), ip(a), "{r}");
            n += 1;
        }
        assert_eq!(n, 100);
    }

    /// The pycryptopan check: key bytes 0 to 31.
    #[test]
    fn pycryptopan() {
        let key: [u8; 32] = std::array::from_fn(|i| i as u8);
        let cp = CryptoPan::new(&key);
        let v4: Ipv4Addr = "192.0.2.1".parse().unwrap();
        assert_eq!(
            Ipv4Addr::from(cp.v4(v4.into())),
            "2.90.93.17".parse::<Ipv4Addr>().unwrap()
        );
        let v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let want: Ipv6Addr = "dd92:2c44:3fc0:ff1e:7ff9:c7f0:8180:7e00".parse().unwrap();
        assert_eq!(Ipv6Addr::from(cp.v6(v6.into())), want);
    }

    #[test]
    fn keeps_prefixes() {
        let cp = CryptoPan::new(&KEY);
        let mut x = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for _ in 0..2000 {
            let a = next() as u32;
            // A second address that shares a random number of leading bits.
            let shared = (next() % 33) as u32;
            let low = (next() as u32).checked_shr(shared + 1).unwrap_or(0);
            let b = if shared == 32 {
                a
            } else {
                a ^ (1u32 << (31 - shared)) ^ low
            };
            assert_eq!(
                (a ^ b).leading_zeros(),
                (cp.v4(a) ^ cp.v4(b)).leading_zeros()
            );
            let a6 = (u128::from(next()) << 64) | u128::from(next());
            let s6 = (next() % 129) as u32;
            let b6 = if s6 == 128 {
                a6
            } else {
                (a6 ^ (1u128 << (127 - s6))) ^ (u128::from(next()) >> s6.min(63))
            };
            assert_eq!(
                (a6 ^ b6).leading_zeros(),
                (cp.v6(a6) ^ cp.v6(b6)).leading_zeros()
            );
        }
    }
}
