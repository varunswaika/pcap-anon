# pcap-anon

Rewrites the IP and MAC addresses in a pcap or pcapng capture so you can share it. IP addresses keep their prefixes ([Crypto-PAn](https://en.wikipedia.org/wiki/Crypto-PAn)): two hosts in one subnet stay in one subnet. One key gives the same mapping in every file. Checksums are fixed, and anything pcap-anon cannot read is cut from the packet, not copied.

![Four addresses before and after pcap-anon: two in one /24 stay in one /24, and a MAC is replaced](https://raw.githubusercontent.com/varunswaika/pcap-anon/main/docs/diagram.svg)

## Install

```sh
cargo binstall pcap-anon   # a release binary for Linux, macOS or Windows
cargo install pcap-anon    # or build it
```

Binaries are also on the [releases page](https://github.com/varunswaika/pcap-anon/releases).

## Use

```sh
pcap-anon --new-key my.key capture.pcapng shared.pcapng   # make a key and keep it secret
pcap-anon --key my.key next.pcap shared2.pcap             # same mapping as before
pcap-anon --headers-only capture.pcap - | tcpdump -r -    # drop payloads too
```

It rewrites addresses in IPv4, IPv6 and its extension headers, ARP, ICMP, neighbour discovery, DNS and DHCP. pcapng comments, names and secrets are dropped. Other payloads are kept unless you pass `--headers-only`, and they can hold names and addresses.

## Speed

hyperfine on a GitHub ubuntu-24.04 runner, 29 November 2026 (`make bench`, or the Bench workflow). A 100 MB synthetic capture, about 192,000 packets between 100,000 hosts:

| Run | Mean |
|---|---|
| `pcap-anon --key k in.pcap out.pcap` | 428 ms (104 to 727 ms) |
| `pcap-anon --key k in.pcap -` (standard output) | 55 ms (1.8 GB/s) |
| `tcprewrite --seed=7 --fixcsum` | 321 ms |

Writing a file, pcap-anon waits for the disk before it renames the output into place, so the file survives a power cut; on the runner's disk that wait is most of the time. tcprewrite does not wait. The rewrite itself, to standard output, is 6 times faster than tcprewrite. tcprewrite's `--seed` scrambles each address on its own, so it does not keep prefixes.

## Build and test

```sh
make build    # target/release/pcap-anon
make check    # Rust tests
make lint     # rustfmt, clippy and ruff
make tshark   # tshark finds no new bad checksums or malformed packets
```

The tests check the Crypto-PAn reference vectors from [yacryptopan](https://github.com/keiichishima/yacryptopan), that no test address survives, and that [packet-lens](https://github.com/varunswaika/packet-lens) sees the same traffic before and after.

Status: [STATUS.md](https://github.com/varunswaika/pcap-anon/blob/main/STATUS.md). Releases: [CHANGELOG.md](https://github.com/varunswaika/pcap-anon/blob/main/CHANGELOG.md). MIT licence.
