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
# tshark shows a pcapng custom block as a frame of bare data. pcap-anon drops
# those blocks, so they are left out of the packet count.
PACKETS = 'frame.protocols != "data"'


def tshark(capture, display_filter=None, fields=("frame.number",)):
    command = ["tshark", "-n", "-r", str(capture), "-T", "fields"]
    for f in fields:
        command += ["-e", f]
    for p in ("ip", "tcp", "udp"):
        command += ["-o", f"{p}.check_checksum:TRUE"]
    if display_filter:
        command += ["-Y", display_filter]
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout


def count(capture, display_filter=None):
    return len(tshark(capture, display_filter).split())


def show(capture, display_filter):
    """Prints the frames that match, with what tshark says is wrong."""
    fields = ("frame.number", "frame.protocols", "_ws.expert.message")
    for line in tshark(capture, display_filter, fields).splitlines():
        print(f"    {capture.name}: {line}")


def main():
    args = sys.argv[1:]
    binary = args[0] if args else str(ROOT / "target/release/pcap-anon")
    captures = [pathlib.Path(a) for a in args[1:]] or sorted(
        (ROOT / "tests/fixtures").glob("*.pcap*")
    )
    worse = []
    print(
        "| Capture | Packets before | after | Bad checksums before | after"
        " | Malformed before | after |"
    )
    print("|---|---|---|---|---|---|---|")
    with tempfile.TemporaryDirectory() as tmp:
        for capture in captures:
            out = pathlib.Path(tmp) / capture.name
            subprocess.run([binary, "-q", str(capture), str(out)], check=True)
            row = [count(capture, PACKETS), count(out, PACKETS)]
            row += [
                count(capture, BAD),
                count(out, BAD),
                count(capture, "_ws.malformed"),
                count(out, "_ws.malformed"),
            ]
            print(f"| {capture.name} | " + " | ".join(map(str, row)) + " |")
            if row[1] != row[0] or row[3] > row[2] or row[5] > row[4]:
                worse.append((capture, out))
        for capture, out in worse:
            print(f"\n{capture.name}: worse after pcap-anon. Before:")
            show(capture, f"{BAD} or _ws.malformed")
            print("After:")
            show(out, f"{BAD} or _ws.malformed")
            if row[0] != row[1]:
                print("All frames before:")
                show(capture, None)
                print("All frames after:")
                show(out, None)
    return 1 if worse else 0


if __name__ == "__main__":
    sys.exit(main())
