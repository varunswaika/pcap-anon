use std::collections::BTreeMap;
use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;

use pcap_anon::{Key, Options, anonymise};

const FIXTURES: [&str; 9] = [
    "ipv4.pcap",
    "ipv6.pcap",
    "sll.pcap",
    "sll2.pcap",
    "null.pcap",
    "raw.pcap",
    "snap.pcap",
    "cut.pcap",
    "meta.pcapng",
];

fn fixture(name: &str) -> Vec<u8> {
    let path: PathBuf = [env!("CARGO_MANIFEST_DIR"), "tests", "fixtures", name]
        .iter()
        .collect();
    fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn key(seed: u8) -> Key {
    Key::from_bytes(std::array::from_fn(|i| {
        seed.wrapping_add(i as u8).wrapping_mul(37)
    }))
}

fn run(input: &[u8], options: Options) -> Vec<u8> {
    let mut out = Vec::new();
    anonymise(input, &mut out, &key(1), options).expect("anonymise");
    out
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// The addresses in addresses.txt, as the bytes that would appear on the wire.
fn addresses() -> Vec<(String, Vec<u8>)> {
    let text = String::from_utf8(fixture("addresses.txt")).unwrap();
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let bytes = match l.parse::<IpAddr>() {
                Ok(IpAddr::V4(a)) => a.octets().to_vec(),
                Ok(IpAddr::V6(a)) => a.octets().to_vec(),
                Err(_) => l
                    .split(':')
                    .map(|h| u8::from_str_radix(h, 16).unwrap())
                    .collect(),
            };
            (l.to_string(), bytes)
        })
        .collect()
}

#[test]
fn no_address_survives() {
    let list = addresses();
    assert!(
        list.len() > 30,
        "addresses.txt lists the fixtures' addresses"
    );
    for name in FIXTURES {
        let input = fixture(name);
        let out = run(&input, Options::default());
        for (text, bytes) in &list {
            assert!(
                !contains(&out, bytes),
                "{text} is still in the output for {name}"
            );
        }
    }
    // And the fixtures do hold them, so the check means something.
    let all: Vec<u8> = FIXTURES.iter().flat_map(|n| fixture(n)).collect();
    let found = list.iter().filter(|(_, b)| contains(&all, b)).count();
    assert!(
        found * 10 >= list.len() * 9,
        "only {found} of {} addresses are in the fixtures",
        list.len()
    );
}

#[test]
fn headers_only_drops_payloads() {
    for name in FIXTURES {
        let out = run(
            &fixture(name),
            Options {
                headers_only: true,
                keep_macs: false,
            },
        );
        assert!(!contains(&out, b"secret"), "a payload survives in {name}");
    }
}

#[test]
fn pcapng_metadata_is_dropped() {
    let out = run(&fixture("meta.pcapng"), Options::default());
    for s in [
        "secret hardware",
        "secret os",
        "secret app",
        "secret comment",
        "secret-eth0",
        "secret description",
        "secret packet comment",
        "secret.host",
        "CLIENT_RANDOM",
        "secret custom",
        "secret stats comment",
    ] {
        assert!(!contains(&out, s.as_bytes()), "{s:?} survives");
    }
}

#[test]
fn same_key_same_mapping() {
    let input = fixture("ipv4.pcap");
    assert_eq!(
        run(&input, Options::default()),
        run(&input, Options::default())
    );
    let mut other = Vec::new();
    anonymise(&input[..], &mut other, &key(2), Options::default()).unwrap();
    assert_ne!(run(&input, Options::default()), other);
}

#[test]
fn keep_macs_keeps_macs() {
    let input = fixture("ipv4.pcap");
    let out = run(
        &input,
        Options {
            headers_only: false,
            keep_macs: true,
        },
    );
    assert!(contains(&out, &[0x00, 0x16, 0x3e, 0x11, 0x22, 0x33]));
}

/// A DHCP classless static route, 10.1.2.0/24 via 10.1.2.1, keeps its shape,
/// and its new prefix is the start of its new router's address.
#[test]
fn dhcp_routes_keep_their_subnet() {
    let route = [0x79, 0x08, 24];
    let input = fixture("ipv4.pcap");
    assert!(contains(&input, &[0x79, 0x08, 24, 10, 1, 2, 10, 1, 2, 1]));
    let out = run(&input, Options::default());
    let at = out
        .windows(3)
        .position(|w| w == route)
        .expect("the route option is still there");
    let (prefix, router) = (&out[at + 3..at + 6], &out[at + 6..at + 10]);
    assert_ne!(prefix, [10, 1, 2]);
    assert_eq!(prefix, &router[..3]);
}

/// What packet-lens sees, with the addresses left out: packets, bytes, flows,
/// talkers, packets per protocol, and packets per flow by protocol and ports.
type Shape = (
    u64,
    u64,
    usize,
    usize,
    Vec<(String, u64)>,
    BTreeMap<(String, u16, u16), u64>,
);

fn shape(bytes: &[u8]) -> Shape {
    let r = packet_lens::analyse(bytes).expect("packet-lens reads it");
    assert!(r.error.is_none(), "packet-lens: {:?}", r.error);
    let protocols = r
        .protocols
        .iter()
        .map(|p| (format!("{}/{}", p.layer, p.name), p.packets))
        .collect();
    let mut flows = BTreeMap::new();
    for f in &r.flows {
        *flows
            .entry((f.protocol.to_string(), f.client_port, f.server_port))
            .or_default() += f.to_server.packets + f.to_client.packets;
    }
    (
        r.packets,
        r.bytes,
        r.flow_count,
        r.talker_count,
        protocols,
        flows,
    )
}

#[test]
fn packet_lens_sees_the_same_traffic() {
    for name in [
        "ipv4.pcap",
        "ipv6.pcap",
        "sll.pcap",
        "sll2.pcap",
        "null.pcap",
        "raw.pcap",
        "meta.pcapng",
    ] {
        let input = fixture(name);
        assert_eq!(
            shape(&run(&input, Options::default())),
            shape(&input),
            "{name}"
        );
    }
}

/// The records of a pcap file: (record header, data).
fn records(file: &[u8]) -> Vec<([u8; 16], Vec<u8>)> {
    let le = file[0] == 0xd4 || file[0] == 0x4d;
    let u32_at = |b: &[u8]| {
        let a = [b[0], b[1], b[2], b[3]];
        if le {
            u32::from_le_bytes(a)
        } else {
            u32::from_be_bytes(a)
        }
    };
    let mut out = Vec::new();
    let mut o = 24;
    while o < file.len() {
        let head: [u8; 16] = file[o..o + 16].try_into().unwrap();
        let n = u32_at(&head[8..]) as usize;
        out.push((head, file[o + 16..o + 16 + n].to_vec()));
        o += 16 + n;
    }
    out
}

fn one_record(file: &[u8], head: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let le = file[0] == 0xd4 || file[0] == 0x4d;
    let n = data.len() as u32;
    let mut out = file[..24].to_vec();
    out.extend_from_slice(&head[..8]);
    out.extend_from_slice(&if le { n.to_le_bytes() } else { n.to_be_bytes() });
    out.extend_from_slice(&head[12..]);
    out.extend_from_slice(data);
    out
}

/// Every packet, cut at every length and with every byte set to 0x00 and
/// 0xff, is read without a panic, and nothing grows.
#[test]
fn damaged_packets_never_panic() {
    for name in [
        "ipv4.pcap",
        "ipv6.pcap",
        "sll.pcap",
        "sll2.pcap",
        "null.pcap",
        "raw.pcap",
        "snap.pcap",
        "cut.pcap",
    ] {
        let file = fixture(name);
        for (head, data) in records(&file) {
            let mut cases = Vec::new();
            for n in 0..data.len() {
                cases.push(data[..n].to_vec());
                for v in [0x00, 0xff] {
                    let mut d = data.clone();
                    d[n] = v;
                    cases.push(d);
                }
            }
            for d in cases {
                let input = one_record(&file, &head, &d);
                let out = run(&input, Options::default());
                assert!(out.len() <= input.len(), "{name}: the output grew");
            }
        }
    }
}

#[test]
fn damaged_files_never_panic() {
    for name in FIXTURES {
        let file = fixture(name);
        // In a pcap file, the file header and the first records; damaged
        // packets are covered above. In pcapng, every block.
        let n = if name.ends_with(".pcapng") {
            file.len()
        } else {
            file.len().min(200)
        };
        for i in 0..n {
            for v in [0x00, 0xff, file[i] ^ 0x80] {
                let mut d = file.clone();
                d[i] = v;
                let _ = anonymise(&d[..], &mut Vec::new(), &key(1), Options::default());
            }
            let _ = anonymise(&file[..i], &mut Vec::new(), &key(1), Options::default());
        }
    }
}

#[test]
fn unreadable_headers_are_cut() {
    let want: Vec<usize> = String::from_utf8(fixture("cut.txt"))
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(|l| l.parse().unwrap())
        .collect();
    let mut out = Vec::new();
    let stats = anonymise(
        &fixture("cut.pcap")[..],
        &mut out,
        &key(1),
        Options::default(),
    )
    .unwrap();
    let got: Vec<usize> = records(&out).iter().map(|(_, d)| d.len()).collect();
    assert_eq!(got, want);
    assert_eq!(stats.cut as usize, want.len());
}

#[test]
fn truncated_file_keeps_whole_packets() {
    let file = fixture("ipv4.pcap");
    let mut out = Vec::new();
    let stats = anonymise(
        &file[..file.len() - 5],
        &mut out,
        &key(1),
        Options::default(),
    )
    .unwrap();
    assert!(stats.truncated);
    assert_eq!(stats.packets as usize, records(&file).len() - 1);
}

#[test]
fn not_a_capture_is_an_error() {
    assert!(
        anonymise(
            &b"hello, this is not a capture"[..],
            &mut Vec::new(),
            &key(1),
            Options::default()
        )
        .is_err()
    );
    assert!(anonymise(&b""[..], &mut Vec::new(), &key(1), Options::default()).is_err());
    // An unsupported link type (802.11, 105) is refused, not copied.
    let mut file = fixture("ipv4.pcap");
    file[20] = 105;
    assert!(anonymise(&file[..], &mut Vec::new(), &key(1), Options::default()).is_err());
}
