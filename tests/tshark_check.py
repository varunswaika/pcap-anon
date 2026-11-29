"""Checks the rewritten test captures with tshark.

For each capture it counts packets, bad IP, TCP, UDP, ICMP, ICMPv6 and IGMP
checksums, and malformed packets, before and after pcap-anon. The rewrite must
keep the packet count and add no bad checksum or malformed packet. It prints a
Markdown table and exits with status 1 if a count gets worse.

Usage: python3 tests/tshark_check.py [pcap-anon binary] [capture...]
"""

import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
PROTOCOLS = ("ip", "tcp", "udp", "icmp", "icmpv6", "igmp")
BAD = " or ".join(f"{p}.checksum.status == 0" for p in PROTOCOLS)


def count(capture, display_filter=None):
    command = ["tshark", "-n", "-r", str(capture), "-T", "fields", "-e", "frame.number"]
    for p in ("ip", "tcp", "udp"):
        command += ["-o", f"{p}.check_checksum:TRUE"]
    if display_filter:
        command += ["-Y", display_filter]
    out = subprocess.run(command, check=True, capture_output=True, text=True).stdout
    return len(out.split())


def main():
    args = sys.argv[1:]
    binary = args[0] if args else str(ROOT / "target/release/pcap-anon")
    captures = [pathlib.Path(a) for a in args[1:]] or sorted(
        (ROOT / "tests/fixtures").glob("*.pcap*")
    )
    worse = []
    print(
        "| Capture | Packets | Bad checksums before | after | Malformed before | after |"
    )
    print("|---|---|---|---|---|---|")
    with tempfile.TemporaryDirectory() as tmp:
        for capture in captures:
            out = pathlib.Path(tmp) / capture.name
            subprocess.run([binary, "-q", str(capture), str(out)], check=True)
            row = [count(capture), count(out)]
            row += [
                count(capture, BAD),
                count(out, BAD),
                count(capture, "_ws.malformed"),
                count(out, "_ws.malformed"),
            ]
            print(
                f"| {capture.name} | {row[0]} | {row[2]} | {row[3]} | {row[4]} | {row[5]} |"
            )
            if row[1] != row[0] or row[3] > row[2] or row[5] > row[4]:
                worse.append(capture.name)
    for name in worse:
        print(f"{name}: worse after pcap-anon")
    return 1 if worse else 0


if __name__ == "__main__":
    sys.exit(main())
