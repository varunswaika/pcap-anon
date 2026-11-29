# Status

**29 November 2026.** Works on the test captures.

- 26 Rust tests pass, including the 100 Crypto-PAn reference vectors and pycryptopan's IPv6 pairs. rustfmt, clippy and ruff are clean.
- The tests check that no address in the test captures survives, that packet-lens sees the same packets, protocols and flows before and after, and that damaged packets and files never panic.
- tshark finds no new bad checksums or malformed packets in the output (`make tshark`, run in CI).
- Not yet tried on large real-world captures. Timed with hyperfine on a 100 MB synthetic capture on a GitHub runner: 55 ms to standard output, 6 times faster than tcprewrite; 428 ms to a file, most of it waiting for the disk (README, Speed).

Next:

1. Run it on a few large public captures and compare with tshark.
2. More link types, such as 802.11 with radiotap.
