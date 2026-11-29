//! Rewrites the IP and MAC addresses in a pcap or pcapng capture so it can be
//! shared.
//!
//! IP addresses go through Crypto-PAn, so the mapping is consistent and keeps
//! prefixes: two hosts in the same /24 stay in the same /24. The same key
//! gives the same mapping in every file. Addresses inside packets are
//! rewritten too: ARP, ICMP errors, DNS answers, DHCP, IPv6 neighbour
//! discovery and more. Anything pcap-anon cannot read is cut, never copied.
//!
//! ```no_run
//! use pcap_anon::{Key, Options, anonymise};
//! let key = Key::random()?;
//! let input = std::fs::File::open("in.pcap")?;
//! let output = std::fs::File::create("out.pcap")?;
//! let stats = anonymise(input, output, &key, Options::default())?;
//! println!("{} packets", stats.packets);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

mod capture;
mod checksum;
mod cryptopan;
mod key;
mod packet;

pub use capture::{Error, Stats, anonymise};
pub use key::Key;
pub use packet::Options;
