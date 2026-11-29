"""Writes a synthetic capture for the benchmark.

Usage: python3 bench/big.py <out.pcap> <megabytes>

TCP and UDP over IPv4 (90%) and IPv6 between 100,000 hosts, with packet sizes
from 64 to 1514 bytes. Checksums are not filled in; neither tool needs them.
"""

import random
import struct
import sys

out, mb = sys.argv[1], int(sys.argv[2])
rng = random.Random(7)
v4 = [rng.getrandbits(32).to_bytes(4, "big") for _ in range(90_000)]
v6 = [
    b"\x20\x01\x0d\xb8" + rng.getrandbits(96).to_bytes(12, "big") for _ in range(10_000)
]
macs = [b"\x02" + rng.getrandbits(40).to_bytes(5, "big") for _ in range(256)]
sizes = [64, 64, 64, 90, 150, 576, 1514, 1514]

with open(out, "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    total, t = 24, 1_700_000_000_000_000
    while total < mb * 1_000_000:
        size = rng.choice(sizes)
        six = rng.random() < 0.1
        tcp = rng.random() < 0.8
        proto = 6 if tcp else 17
        size = max(size, 14 + (40 if six else 20) + (20 if tcp else 8))
        eth = (
            rng.choice(macs) + rng.choice(macs) + (b"\x86\xdd" if six else b"\x08\x00")
        )
        if six:
            ip = (
                struct.pack(">IHBB", 6 << 28, size - 54, proto, 64)
                + rng.choice(v6)
                + rng.choice(v6)
            )
        else:
            ip = (
                struct.pack(">BBHHHBBH", 0x45, 0, size - 14, 1, 0, 64, proto, 0)
                + rng.choice(v4)
                + rng.choice(v4)
            )
        ports = struct.pack(
            ">HH", rng.randrange(1024, 65535), rng.choice((53, 80, 443, 8080))
        )
        if tcp:
            head = ports + struct.pack(">IIBBHHH", 1, 1, 0x50, 0x18, 512, 0x1234, 0)
        else:
            head = ports + struct.pack(">HH", size - 14 - len(ip), 0x1234)
        body = eth + ip + head
        frame = body + bytes(max(0, size - len(body)))
        t += rng.randrange(1, 200)
        f.write(
            struct.pack("<IIII", t // 1_000_000, t % 1_000_000, len(frame), len(frame))
            + frame
        )
        total += 16 + len(frame)
