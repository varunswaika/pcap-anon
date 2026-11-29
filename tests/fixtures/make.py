"""Makes the test captures in this folder.

Run from the repository root:
    uv run --no-project --with scapy==2.6.1 python tests/fixtures/make.py

Each capture covers the headers pcap-anon rewrites. Every address used is
written to addresses.txt, so the tests can check none survives. Addresses
pcap-anon keeps on purpose (unspecified, loopback, broadcast, group MACs) are
left out of that list.
"""

import struct
from pathlib import Path

from scapy.all import (
    ARP,
    BOOTP,
    DHCP,
    DNS,
    DNSQR,
    DNSRR,
    DNSRROPT,
    HAO,
    ICMP,
    IP,
    SCTP,
    TCP,
    UDP,
    Dot1Q,
    EDNS0ClientSubnet,
    Ether,
    ICMPv6DestUnreach,
    ICMPv6EchoRequest,
    ICMPv6MLDMultAddrRec,
    ICMPv6MLQuery2,
    ICMPv6MLReport,
    ICMPv6MLReport2,
    ICMPv6ND_NA,
    ICMPv6ND_NS,
    ICMPv6ND_RA,
    ICMPv6ND_Redirect,
    ICMPv6ND_RS,
    ICMPv6NDOptDstLLAddr,
    ICMPv6NDOptMTU,
    ICMPv6NDOptPrefixInfo,
    ICMPv6NDOptRDNSS,
    ICMPv6NDOptRedirectedHdr,
    ICMPv6NDOptRouteInfo,
    ICMPv6NDOptSrcLLAddr,
    ICMPv6Unknown,
    IPOption_LSRR,
    IPOption_RR,
    IPv6,
    IPv6ExtHdrDestOpt,
    IPv6ExtHdrFragment,
    IPv6ExtHdrHopByHop,
    IPv6ExtHdrRouting,
    IPv6ExtHdrSegmentRouting,
    Raw,
    raw,
)
from scapy.contrib.igmp import IGMP
from scapy.contrib.igmpv3 import IGMPv3, IGMPv3gr, IGMPv3mr

HERE = Path(__file__).parent

# Unicast hosts. Documentation ranges and private ranges, plus two public ones.
A, B, C, D = "10.1.2.3", "10.1.2.77", "93.184.216.34", "198.51.100.9"
GW, DNS4, ECS4 = "10.1.2.1", "192.0.2.53", "203.0.113.0"
X6, Y6, Z6 = "2001:db8:1::10", "2001:db8:1::20", "2606:2800:220:1:248:1893:25c8:1946"
LL6, R6, HOME6 = "fe80::1234:56ff:fe78:9abc", "fe80::1", "2001:db8:99::5"
M1, M2, M3 = "00:16:3e:11:22:33", "52:54:00:aa:bb:cc", "a4:83:e7:01:02:03"
SECRET = b"secret payload: user=alice"

addresses = set()


def note(*xs):
    addresses.update(xs)


def pcap(name, link, frames, big=False, nano=False):
    """Writes a pcap file by hand, so its byte order and resolution can vary."""
    e = ">" if big else "<"
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    out = struct.pack(e + "IHHiIII", magic, 2, 4, 0, 0, 65535, link)
    for i, f in enumerate(frames):
        data, orig = f if isinstance(f, tuple) else (raw(f), None)
        out += (
            struct.pack(
                e + "IIII", 1700000000 + i, i * 1000, len(data), orig or len(data)
            )
            + data
        )
    (HERE / name).write_bytes(out)


def ipv4_frames():
    note(A, B, C, D, GW, DNS4, M1, M2, M3)
    eth = lambda: Ether(src=M1, dst=M2)
    f = []
    # TCP both ways, with a payload.
    f.append(eth() / IP(src=A, dst=C) / TCP(sport=40000, dport=80, flags="S"))
    f.append(
        Ether(src=M2, dst=M1)
        / IP(src=C, dst=A)
        / TCP(sport=80, dport=40000, flags="SA")
    )
    f.append(
        eth() / IP(src=A, dst=C) / TCP(sport=40000, dport=80, flags="PA") / Raw(SECRET)
    )
    # A VLAN tag and a double tag.
    f.append(
        eth()
        / Dot1Q(vlan=10)
        / IP(src=B, dst=D)
        / UDP(sport=5000, dport=6000)
        / Raw(SECRET)
    )
    f.append(
        Ether(src=M1, dst=M2, type=0x88A8)
        / Dot1Q(vlan=20)
        / Dot1Q(vlan=30)
        / IP(src=B, dst=C)
        / TCP(sport=1, dport=2)
    )
    # DNS: A, AAAA, client subnet and HTTPS hints.
    note(Z6, ECS4)
    f.append(
        eth()
        / IP(src=A, dst=DNS4)
        / UDP(sport=33333, dport=53)
        / DNS(
            rd=1,
            qd=DNSQR(qname="secret.example"),
            ar=DNSRROPT(rdata=[EDNS0ClientSubnet(source_plen=24, address=ECS4)]),
        )
    )
    https = (
        struct.pack(">H", 1)
        + b"\x00"
        + struct.pack(">HH", 4, 8)
        + bytes(map(int, C.split(".")))
        + bytes(map(int, D.split(".")))
    )
    https += struct.pack(">HH", 6, 16) + bytes(IPv6(dst=Z6))[24:40]
    f.append(
        Ether(src=M2, dst=M1)
        / IP(src=DNS4, dst=A)
        / UDP(sport=53, dport=33333)
        / DNS(
            id=7,
            qr=1,
            qd=DNSQR(qname="secret.example"),
            an=[
                DNSRR(rrname="secret.example", type="A", rdata=C),
                DNSRR(rrname="secret.example", type="AAAA", rdata=Z6),
                DNSRR(rrname="secret.example", type=65, rdata=https),
            ],
        )
    )
    # ICMP: echo, an error that quotes a packet, a redirect, a router advertisement.
    f.append(eth() / IP(src=A, dst=C) / ICMP(type=8) / Raw(SECRET))
    f.append(
        Ether(src=M2, dst=M1)
        / IP(src=GW, dst=A)
        / ICMP(type=3, code=3)
        / IP(src=A, dst=D)
        / UDP(sport=4444, dport=5555)
    )
    f.append(
        Ether(src=M2, dst=M1)
        / IP(src=GW, dst=A)
        / ICMP(type=5, code=1, gw=B)
        / IP(src=A, dst=D)
        / TCP(sport=4, dport=5)
    )
    f.append(
        Ether(src=M2, dst="ff:ff:ff:ff:ff:ff")
        / IP(src=GW, dst="255.255.255.255")
        / ICMP(type=9, unused=0x0102001E)
        / Raw(bytes(map(int, GW.split("."))) + b"\0\0\0\0")
    )
    # ARP.
    f.append(
        Ether(src=M1, dst="ff:ff:ff:ff:ff:ff")
        / ARP(op=1, hwsrc=M1, psrc=A, hwdst="00:00:00:00:00:00", pdst=GW)
    )
    f.append(Ether(src=M3, dst=M1) / ARP(op=2, hwsrc=M3, psrc=GW, hwdst=M1, pdst=A))
    # DHCP, with address options, a client id and relay information.
    note("10.1.2.200", "10.1.2.0")
    f.append(
        Ether(src=M1, dst="ff:ff:ff:ff:ff:ff")
        / IP(src="0.0.0.0", dst="255.255.255.255")
        / UDP(sport=68, dport=67)
        / BOOTP(chaddr=bytes.fromhex(M1.replace(":", "")), xid=1)
        / DHCP(
            options=[
                ("message-type", "discover"),
                ("client_id", b"\x01" + bytes.fromhex(M1.replace(":", ""))),
                ("requested_addr", "10.1.2.200"),
                (
                    "relay_agent_information",
                    b"\x01\x04" + bytes(map(int, A.split("."))),
                ),
                "end",
            ]
        )
    )
    f.append(
        Ether(src=M3, dst=M1)
        / IP(src=GW, dst="10.1.2.200")
        / UDP(sport=67, dport=68)
        / BOOTP(
            op=2,
            yiaddr="10.1.2.200",
            siaddr=GW,
            giaddr=B,
            chaddr=bytes.fromhex(M1.replace(":", "")),
            xid=1,
        )
        / DHCP(
            options=[
                ("message-type", "offer"),
                ("server_id", GW),
                ("router", GW),
                ("name_server", DNS4, D),
                ("subnet_mask", "255.255.255.0"),
                ("classless_static_routes", "10.1.2.0/24:" + GW),
                "end",
            ]
        )
    )
    # IGMP v2 and v3, to multicast MACs.
    note("239.1.2.3", "239.9.9.9", "232.1.1.1")
    f.append(
        Ether(src=M1, dst="01:00:5e:01:02:03")
        / IP(src=A, dst="239.1.2.3", ttl=1)
        / IGMP(type=0x16, gaddr="239.1.2.3")
    )
    f.append(
        Ether(src=M1, dst="01:00:5e:00:00:16")
        / IP(src=A, dst="224.0.0.22", ttl=1)
        / IGMPv3(type=0x22)
        / IGMPv3mr(
            records=[
                IGMPv3gr(rtype=1, maddr="232.1.1.1", srcaddrs=[C, D]),
                IGMPv3gr(rtype=2, maddr="239.9.9.9"),
            ]
        )
    )
    note("224.0.0.22")
    # IPv4 options: record route and a loose source route still in progress.
    f.append(
        eth()
        / IP(src=A, dst=GW, options=[IPOption_RR(routers=[B, "0.0.0.0"])])
        / UDP(sport=1, dport=2)
    )
    f.append(
        eth()
        / IP(src=A, dst=B, options=[IPOption_LSRR(routers=[GW, D], pointer=4)])
        / TCP(sport=3, dport=4)
    )
    # Fragments: the first and a later one.
    from scapy.all import fragment

    for p in fragment(
        IP(src=A, dst=D, id=99) / UDP(sport=7, dport=8) / Raw(SECRET * 4), fragsize=32
    ):
        f.append(eth() / p)
    # Tunnels, ESP and SCTP.
    f.append(eth() / IP(src=GW, dst=C) / IP(src=A, dst=D) / TCP(sport=9, dport=10))
    f.append(eth() / IP(src=GW, dst=C) / IPv6(src=X6, dst=Y6) / UDP(sport=9, dport=10))
    note(X6, Y6)
    f.append(eth() / IP(src=A, dst=C, proto=50) / Raw(b"\0\0\0\x01\0\0\0\x02" + SECRET))
    f.append(eth() / IP(src=A, dst=C) / SCTP(sport=1, dport=2) / Raw(SECRET))
    # MPTCP ADD_ADDR (kind 30, subtype 3), IPv4, with a port and an HMAC.
    add_addr = (
        bytes([30, 18, 0x30, 1])
        + bytes(map(int, D.split(".")))
        + b"\x1f\x90"
        + b"\x11" * 8
    )
    f.append(
        eth()
        / IP(src=A, dst=C)
        / TCP(
            sport=5, dport=6, options=[(30, add_addr[2:]), ("NOP", None), ("NOP", None)]
        )
    )
    # mDNS to a multicast MAC, and a frame with a non-zero trailer.
    note("224.0.0.251")
    f.append(
        Ether(src=M1, dst="01:00:5e:00:00:fb")
        / IP(src=A, dst="224.0.0.251")
        / UDP(sport=5353, dport=5353)
        / DNS(qr=1, an=DNSRR(rrname="secret.local", type="A", rdata=B))
    )
    f.append(
        raw(eth() / IP(src=A, dst=C) / UDP(sport=1, dport=2))
        + bytes.fromhex(M3.replace(":", ""))
        + b"\0" * 10
    )
    return f


def ipv6_frames():
    note(
        X6,
        Y6,
        Z6,
        LL6,
        R6,
        HOME6,
        M1,
        M2,
        M3,
        "2001:db8:1::",
        "2001:db8:2::53",
        "2001:db8:5::",
    )
    eth = lambda: Ether(src=M1, dst=M2)
    f = []
    f.append(eth() / IPv6(src=X6, dst=Z6) / TCP(sport=40000, dport=443, flags="S"))
    f.append(
        eth()
        / IPv6(src=X6, dst=Z6)
        / TCP(sport=40000, dport=443, flags="PA")
        / Raw(SECRET)
    )
    f.append(
        eth()
        / IPv6(src=X6, dst="2001:db8:2::53")
        / UDP(sport=3000, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="secret.example", qtype="AAAA"))
    )
    f.append(
        Ether(src=M2, dst=M1)
        / IPv6(src="2001:db8:2::53", dst=X6)
        / UDP(sport=53, dport=3000)
        / DNS(
            qr=1,
            qd=DNSQR(qname="secret.example", qtype="AAAA"),
            an=DNSRR(rrname="secret.example", type="AAAA", rdata=Z6),
        )
    )
    f.append(eth() / IPv6(src=X6, dst=Y6) / ICMPv6EchoRequest(data=SECRET))
    f.append(
        Ether(src=M2, dst=M1)
        / IPv6(src=R6, dst=X6)
        / ICMPv6DestUnreach()
        / IPv6(src=X6, dst=Z6)
        / UDP(sport=1, dport=2)
    )
    # Neighbour discovery.
    f.append(
        Ether(src=M1, dst="33:33:ff:78:9a:bc")
        / IPv6(src=X6, dst="ff02::1:ff78:9abc", hlim=255)
        / ICMPv6ND_NS(tgt=LL6)
        / ICMPv6NDOptSrcLLAddr(lladdr=M1)
    )
    note("ff02::1:ff78:9abc")
    f.append(
        Ether(src=M3, dst=M1)
        / IPv6(src=LL6, dst=X6, hlim=255)
        / ICMPv6ND_NA(tgt=LL6, R=0, S=1)
        / ICMPv6NDOptDstLLAddr(lladdr=M3)
    )
    f.append(
        Ether(src=M1, dst="33:33:00:00:00:02")
        / IPv6(src=LL6, dst="ff02::2", hlim=255)
        / ICMPv6ND_RS()
        / ICMPv6NDOptSrcLLAddr(lladdr=M1)
    )
    f.append(
        Ether(src=M2, dst="33:33:00:00:00:01")
        / IPv6(src=R6, dst="ff02::1", hlim=255)
        / ICMPv6ND_RA()
        / ICMPv6NDOptSrcLLAddr(lladdr=M2)
        / ICMPv6NDOptMTU()
        / ICMPv6NDOptPrefixInfo(prefixlen=64, prefix="2001:db8:1::")
        / ICMPv6NDOptRDNSS(dns=["2001:db8:2::53"])
        / ICMPv6NDOptRouteInfo(plen=48, prefix="2001:db8:5::")
    )
    note("ff02::2", "ff02::1")
    f.append(
        Ether(src=M2, dst=M1)
        / IPv6(src=R6, dst=X6, hlim=255)
        / ICMPv6ND_Redirect(tgt=LL6, dst=Z6)
        / ICMPv6NDOptDstLLAddr(lladdr=M3)
        / ICMPv6NDOptRedirectedHdr(pkt=IPv6(src=X6, dst=Z6) / UDP(sport=5, dport=6))
    )
    # Multicast listeners: v1 report, v2 query with sources, v2 report.
    note("ff0e::1:2", "ff3e::8000:1", "ff02::16")
    f.append(
        Ether(src=M1, dst="33:33:00:01:00:02")
        / IPv6(src=LL6, dst="ff0e::1:2", hlim=1)
        / IPv6ExtHdrHopByHop()
        / ICMPv6MLReport(mladdr="ff0e::1:2")
    )
    f.append(
        Ether(src=M2, dst="33:33:00:00:00:01")
        / IPv6(src=R6, dst="ff02::1", hlim=1)
        / IPv6ExtHdrHopByHop()
        / ICMPv6MLQuery2(mladdr="ff3e::8000:1", sources=[Z6, Y6])
    )
    f.append(
        Ether(src=M1, dst="33:33:00:00:00:16")
        / IPv6(src=LL6, dst="ff02::16", hlim=1)
        / IPv6ExtHdrHopByHop()
        / ICMPv6MLReport2(
            records=[ICMPv6MLDMultAddrRec(rtype=1, dst="ff3e::8000:1", sources=[Z6])]
        )
    )
    # Extension headers: a type 0 route and a segment route, both with hops left,
    # fragments, and a home address option.
    f.append(
        eth()
        / IPv6(src=X6, dst=Y6)
        / IPv6ExtHdrRouting(addresses=[Z6, "2001:db8:5::7"], segleft=2)
        / UDP(sport=1, dport=2)
    )
    note("2001:db8:5::7", "2001:db8:5::8")
    f.append(
        eth()
        / IPv6(src=X6, dst=Y6)
        / IPv6ExtHdrSegmentRouting(
            addresses=["2001:db8:5::8", Y6], segleft=1, lastentry=1
        )
        / TCP(sport=1, dport=2)
    )
    from scapy.all import fragment6

    for p in fragment6(
        IPv6(src=X6, dst=Z6)
        / IPv6ExtHdrFragment(id=5)
        / UDP(sport=7, dport=8)
        / Raw(SECRET * 4),
        80,
    ):
        f.append(eth() / p)
    f.append(
        eth()
        / IPv6(src=X6, dst=Y6)
        / IPv6ExtHdrDestOpt(options=[HAO(hoa=HOME6)])
        / UDP(sport=1, dport=2)
    )
    return f


def cut_frames():
    """Headers pcap-anon can't read, each with the length it must be cut to."""
    eth = lambda: Ether(src=M1, dst=M2)
    a = bytes(map(int, A.split(".")))
    return [
        # An unknown protocol (GRE): cut after the IP header.
        (eth() / IP(src=A, dst=C, proto=47) / Raw(SECRET + a), 34),
        # An unknown EtherType (LLDP): cut after the Ethernet header.
        (Ether(src=M1, dst="01:80:c2:00:00:0e", type=0x88CC) / Raw(SECRET + a), 14),
        # A routing header type pcap-anon doesn't know (RPL, type 3).
        (
            eth()
            / IPv6(src=X6, dst=Y6, nh=43)
            / Raw(bytes([17, 2, 3, 1, 0, 0, 0, 0]) + bytes(16) + SECRET + a),
            54,
        ),
        # Unknown ICMP and ICMPv6 types: cut after type, code and checksum.
        (eth() / IP(src=A, dst=C) / ICMP(type=42) / Raw(SECRET + a), 38),
        (
            eth() / IPv6(src=X6, dst=Y6) / ICMPv6Unknown(type=200, msgbody=SECRET + a),
            58,
        ),
        # ARP for another hardware type: cut after the fixed part.
        (
            eth()
            / ARP(
                hwtype=6, hwlen=8, hwsrc=b"secret!!", psrc=A, hwdst=b"secret!!", pdst=C
            ),
            22,
        ),
        # An unknown IPv6 next header (OSPF, 89), after a hop-by-hop header.
        (
            eth() / IPv6(src=X6, dst=Y6) / IPv6ExtHdrHopByHop(nh=89) / Raw(SECRET + a),
            62,
        ),
    ]


def cooked(kind, frames):
    """Linux cooked headers (SLL and SLL2) in front of the IP part of each frame."""
    out = []
    for f in frames:
        ip = raw(f[IP] if IP in f else f[IPv6])
        proto = 0x0800 if IP in f else 0x86DD
        mac = bytes.fromhex(f[Ether].src.replace(":", ""))
        if kind == 113:
            out.append(
                struct.pack(">HHH", 0, 1, 6)
                + mac
                + b"\0\0"
                + struct.pack(">H", proto)
                + ip
            )
        else:
            out.append(
                struct.pack(">HHIHBB", proto, 0, 2, 1, 0, 6) + mac + b"\0\0" + ip
            )
    return out


def null(frames):
    out = []
    for f in frames:
        if IP in f:
            out.append(struct.pack("<I", 2) + raw(f[IP]))
        else:
            out.append(struct.pack("<I", 30) + raw(f[IPv6]))
    return out


def option(code, value, e):
    pad = (-len(value)) % 4
    return struct.pack(e + "HH", code, len(value)) + value + b"\0" * pad


def block(kind, body, e):
    n = 12 + len(body)
    return struct.pack(e + "II", kind, n) + body + struct.pack(e + "I", n)


def section(e, frames, extra):
    """One pcapng section full of metadata that must not survive."""
    opts = (
        option(2, b"secret hardware", e)
        + option(3, b"secret os", e)
        + option(4, b"secret app", e)
        + option(1, b"secret comment", e)
        + option(0, b"", e)
    )
    out = block(0x0A0D0D0A, struct.pack(e + "IHHq", 0x1A2B3C4D, 1, 0, -1) + opts, e)
    iface = (
        option(2, b"secret-eth0", e)
        + option(3, b"secret description", e)
        + option(4, bytes([10, 1, 2, 3, 255, 255, 255, 0]), e)
        + option(6, bytes.fromhex(M1.replace(":", "")), e)
        + option(9, b"\x06", e)
        + option(8, struct.pack(e + "Q", 10**9), e)
        + option(0, b"", e)
    )
    out += block(1, struct.pack(e + "HHI", 1, 0, 65535) + iface, e)
    for i, f in enumerate(frames):
        data = raw(f)
        body = (
            struct.pack(e + "IIIII", 0, 0, 1000 + i, len(data), len(data))
            + data
            + b"\0" * ((-len(data)) % 4)
        )
        body += (
            option(1, b"secret packet comment", e)
            + option(2, struct.pack(e + "I", 1), e)
            + option(0, b"", e)
        )
        out += block(6, body, e)
    if extra:
        data = raw(frames[0])
        out += block(
            3, struct.pack(e + "I", len(data)) + data + b"\0" * ((-len(data)) % 4), e
        )
        data = raw(frames[1])
        out += block(
            2,
            struct.pack(e + "HHIIII", 0, 0, 0, 2000, len(data), len(data))
            + data
            + b"\0" * ((-len(data)) % 4)
            + option(0, b"", e),
            e,
        )
        nrb = (
            struct.pack(e + "HH", 1, 4 + 12)
            + bytes(map(int, A.split(".")))
            + b"secret.host\0"
            + struct.pack(e + "HH", 0, 0)
        )
        out += block(4, nrb, e)
        secrets = b"CLIENT_RANDOM secret key log line\n"
        secrets += b"\0" * ((-len(secrets)) % 4)
        out += block(10, struct.pack(e + "II", 0x544C534B, len(secrets)) + secrets, e)
        out += block(0xBAD, struct.pack(e + "I", 32473) + b"secret custom\0\0\0", e)
        out += block(
            5,
            struct.pack(e + "III", 0, 0, 3000)
            + option(1, b"secret stats comment", e)
            + option(4, struct.pack(e + "Q", 5), e)
            + option(0, b"", e),
            e,
        )
    return out


def main():
    v4, v6 = ipv4_frames(), ipv6_frames()
    pcap("ipv4.pcap", 1, v4)
    pcap("ipv6.pcap", 1, v6, big=True, nano=True)
    cuts = cut_frames()
    pcap("cut.pcap", 1, [f for f, _ in cuts])
    (HERE / "cut.txt").write_text(
        "# The length each packet in cut.pcap is cut to.\n"
        + "\n".join(str(n) for _, n in cuts)
        + "\n"
    )
    mixed = [v4[0], v4[2], v4[5], v6[0], v6[4], v6[5]]
    pcap("sll.pcap", 113, cooked(113, mixed))
    pcap("sll2.pcap", 276, cooked(276, mixed), big=True)
    pcap("null.pcap", 0, null(mixed))
    pcap("raw.pcap", 101, [raw(f[IP]) if IP in f else raw(f[IPv6]) for f in mixed])
    # Captures cut short by the snap length, at every interesting point.
    snapped = []
    for f in [v4[2], v4[6], v4[11], v4[13], v6[1], v6[6], v6[9]]:
        data = raw(f)
        for n in (6, 12, 14, 20, 26, 30, 34, 38, 42, 54, 62, 70, 80):
            if n < len(data):
                snapped.append((data[:n], len(data)))
    pcap("snap.pcap", 1, snapped)
    (HERE / "meta.pcapng").write_bytes(
        section("<", v4[:4], True) + section(">", v6[:3], False)
    )
    macs = {a for a in addresses if ":" in a and len(a) == 17 and "::" not in a}
    lines = sorted(addresses - macs) + sorted(macs)
    (HERE / "addresses.txt").write_text(
        "# Every address in the fixtures that pcap-anon must rewrite.\n"
        + "\n".join(lines)
        + "\n"
    )


main()
