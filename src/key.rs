//! The 32-byte secret behind every mapping.

use std::fmt;

/// The same key always gives the same mapping, so keep it as secret as the
/// addresses it hides. Debug output never shows it.
#[derive(Clone)]
pub struct Key(pub(crate) [u8; 32]);

impl Key {
    pub fn from_bytes(bytes: [u8; 32]) -> Key {
        Key(bytes)
    }

    /// A fresh key from the operating system's random source.
    pub fn random() -> Result<Key, getrandom::Error> {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes)?;
        Ok(Key(bytes))
    }

    /// A key file holds 64 hex digits, with any whitespace, or 32 raw bytes.
    pub fn parse(file: &[u8]) -> Option<Key> {
        let digits: Vec<u8> = file
            .iter()
            .copied()
            .filter(|b| !b.is_ascii_whitespace())
            .collect();
        if digits.len() == 64 && digits.iter().all(u8::is_ascii_hexdigit) {
            let mut bytes = [0u8; 32];
            for (i, pair) in digits.chunks(2).enumerate() {
                let s = std::str::from_utf8(pair).ok()?;
                bytes[i] = u8::from_str_radix(s, 16).ok()?;
            }
            return Some(Key(bytes));
        }
        <[u8; 32]>::try_from(file).ok().map(Key)
    }

    /// The text of a key file: 64 hex digits and a newline.
    pub fn to_file(&self) -> String {
        let mut s: String = self.0.iter().map(|b| format!("{b:02x}")).collect();
        s.push('\n');
        s
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key(hidden)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let k = Key::random().unwrap();
        assert_eq!(Key::parse(k.to_file().as_bytes()).unwrap().0, k.0);
        assert_eq!(Key::parse(&k.0).unwrap().0, k.0);
        assert!(Key::parse(b"too short").is_none());
        assert!(Key::parse(&[b'g'; 64]).is_none());
        assert_eq!(format!("{k:?}"), "Key(hidden)");
    }
}
