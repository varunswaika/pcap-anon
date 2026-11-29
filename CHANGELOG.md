# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [0.1.1] - 2026-11-29

### Changed

- The output is flushed to disk before it is renamed into place, so it survives a power cut.

## [0.1.0] - 2026-11-29

### Added

- Rewrites IPv4 and IPv6 addresses with Crypto-PAn, so prefixes are kept, and MAC addresses with a keyed mapping.
- Reads and writes pcap (either byte order, micro or nanosecond times) and pcapng (several sections and interfaces).
- Links: Ethernet with VLAN tags, Linux cooked v1 and v2, BSD loopback and raw IP.
- Rewrites addresses in IPv4 options, IPv6 extension headers, ARP, ICMP, ICMPv6 and neighbour discovery, MLD, IGMP, DNS, DHCP and MPTCP.
- Fixes IP, TCP, UDP and ICMP checksums.
- Cuts a packet at any header it cannot read, and drops pcapng comments, names, secrets and custom blocks.
- `--key`, `--new-key` (saved with mode 600), `--headers-only` and `--keep-macs`. Reads and writes standard input and output.
- Release binaries for Linux, macOS and Windows, installable with `cargo binstall`.

[0.1.1]: https://github.com/varunswaika/pcap-anon/releases/tag/v0.1.1
[0.1.0]: https://github.com/varunswaika/pcap-anon/releases/tag/v0.1.0
