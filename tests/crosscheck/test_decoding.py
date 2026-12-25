import ipaddress
import random

import dpkt
import pytest
from scapy.all import (
    AH,
    ARP,
    ICMP,
    IP,
    TCP,
    UDP,
    Dot1AD,
    Dot1Q,
    Ether,
    ICMPv6EchoRequest,
    IPv6,
    IPv6ExtHdrDestOpt,
    IPv6ExtHdrFragment,
    IPv6ExtHdrHopByHop,
    PcapNgWriter,
    PcapReader,
    PcapWriter,
    Raw,
)

FLAG_LETTERS = "FSRPAUEC"
SYNTHETIC = [
    "assorted.pcapng",
    "beacon.pcapng",
    "browsing.pcap",
    "browsing-short-snap.pcap",
    "dns-tunnel.pcap",
    "host-sweep.pcapng",
    "overlap.pcap",
    "port-scan.pcap",
    "syn-flood.pcapng",
]


def expected_from_scapy(frame):
    expected = {
        "source_mac": frame[Ether].src,
        "destination_mac": frame[Ether].dst,
        "vlans": [layer.vlan for layer in frame.iterpayloads() if isinstance(layer, (Dot1Q, Dot1AD))],
    }
    network = frame.getlayer(IP) or frame.getlayer(IPv6)
    if network is None:
        return expected
    expected["source"] = str(ipaddress.ip_address(network.src))
    expected["destination"] = str(ipaddress.ip_address(network.dst))
    expected["hop_limit"] = network.ttl if isinstance(network, IP) else network.hlim
    fragment = frame.getlayer(IPv6ExtHdrFragment)
    offset = network.frag if isinstance(network, IP) else (fragment.offset if fragment else 0)
    if offset:
        expected["transport"] = "none"
        return expected
    tcp, udp = frame.getlayer(TCP), frame.getlayer(UDP)
    if tcp is not None and tcp.underlayer is not None and ICMP not in frame:
        expected |= {
            "transport": "tcp",
            "source_port": tcp.sport,
            "destination_port": tcp.dport,
            "sequence": tcp.seq,
            "acknowledgement": tcp.ack,
            "window": tcp.window,
            "flags": "".join(letter for i, letter in enumerate(FLAG_LETTERS) if int(tcp.flags) & (1 << i)),
        }
    elif udp is not None and ICMP not in frame:
        expected |= {
            "transport": "udp",
            "source_port": udp.sport,
            "destination_port": udp.dport,
            "payload_length": udp.len - 8,
        }
    elif ICMP in frame:
        expected |= {"transport": "icmp", "icmp_type": frame[ICMP].type, "icmp_code": frame[ICMP].code}
    elif ICMPv6EchoRequest in frame:
        expected |= {"transport": "icmpv6", "icmp_type": 128, "icmp_code": 0}
    return expected


def assert_same(actual, frames):
    assert len(actual) == len(frames)
    for decoded, frame in zip(actual, frames):
        expected = expected_from_scapy(frame)
        assert {key: decoded.get(key) for key in expected} == expected, decoded["number"]
        assert decoded["captured_length"] == len(frame)
        assert abs(int(decoded["time_ns"]) - int(frame.time * 1_000_000_000)) <= 1000


@pytest.mark.parametrize("name", SYNTHETIC)
def test_synthetic_captures_match_scapy(captures, packets, name):
    with PcapReader(str(captures / name)) as reader:
        assert_same(packets(captures / name), list(reader))


@pytest.mark.parametrize("name", ["browsing.pcap", "port-scan.pcap", "beacon.pcapng", "syn-flood.pcapng"])
def test_synthetic_captures_match_dpkt(captures, packets, name):
    actual = packets(captures / name)
    with open(captures / name, "rb") as file:
        reader = dpkt.pcap.UniversalReader(file)
        count = 0
        for decoded, (_, data) in zip(actual, reader):
            segment = dpkt.ethernet.Ethernet(data).data.data
            assert (segment.sport, segment.dport) == (decoded["source_port"], decoded["destination_port"])
            assert len(segment.data) == decoded["payload_length"]
            if isinstance(segment, dpkt.tcp.TCP):
                assert (segment.seq, segment.ack) == (decoded["sequence"], decoded["acknowledgement"])
            count += 1
    assert count == len(actual)


def test_synthetic_checksums_are_real(captures):
    with PcapReader(str(captures / "assorted.pcapng")) as reader:
        for frame in reader:
            for layer in (IP, TCP, UDP):
                if layer not in frame or ICMP in frame or (IP in frame and (frame[IP].frag or frame[IP].flags.MF)):
                    continue
                stored = frame[layer].chksum
                fresh = frame.copy()
                del fresh[layer].chksum
                assert Ether(bytes(fresh))[layer].chksum == stored


def random_frame(rng):
    link = Ether(src=rng.randbytes(6).hex(":"), dst=rng.randbytes(6).hex(":"))
    tags = rng.choice([0, 0, 1, 2])
    if tags == 2:
        link = link / Dot1AD(vlan=rng.randrange(4096)) / Dot1Q(vlan=rng.randrange(4096))
    elif tags == 1:
        link = link / Dot1Q(vlan=rng.randrange(4096))
    if rng.random() < 0.05:
        return link / ARP(psrc="192.0.2.1", pdst="192.0.2.2")
    if rng.random() < 0.5:
        options = rng.choice([b"", b"\x01\x01\x01\x00", b"\x01" * 12])
        network = IP(
            src=str(ipaddress.IPv4Address(rng.randbytes(4))),
            dst=str(ipaddress.IPv4Address(rng.randbytes(4))),
            ttl=rng.randrange(1, 256),
            options=Raw(options) if options else [],
        )
        ping = ICMP(type=8, id=rng.randrange(65536))
    else:
        network = IPv6(
            src=str(ipaddress.IPv6Address(rng.randbytes(16))),
            dst=str(ipaddress.IPv6Address(rng.randbytes(16))),
            hlim=rng.randrange(1, 256),
        )
        for extension in (IPv6ExtHdrHopByHop(), IPv6ExtHdrDestOpt(), IPv6ExtHdrFragment(offset=0, m=0), AH(icv=bytes(12))):
            if rng.random() < 0.25:
                network = network / extension
        ping = ICMPv6EchoRequest(id=rng.randrange(65536))
    ports = {"sport": rng.randrange(1, 65536), "dport": rng.choice([40000, 50001, 61234])}
    tcp_options = rng.choice([[], [("MSS", 1460), ("NOP", None), ("WScale", 7)], [("Timestamp", (1, 2))]])
    transport = rng.choice(
        [
            TCP(**ports, seq=rng.getrandbits(32), ack=rng.getrandbits(32), flags=rng.randrange(256), window=rng.randrange(65536), options=tcp_options),
            UDP(**ports),
            ping,
        ]
    )
    return link / network / transport / Raw(rng.randbytes(rng.randrange(0, 300)))


@pytest.mark.parametrize("suffix", ["pcap", "big-endian.pcap", "pcapng"])
def test_random_scapy_packets(tmp_path, packets, suffix):
    rng = random.Random(20260101)
    frames = [Ether(bytes(random_frame(rng))) for _ in range(1500)]
    for index, frame in enumerate(frames):
        frame.time = 1_767_225_600 + index * 0.25
    path = tmp_path / f"random.{suffix}"
    writer = PcapNgWriter(str(path)) if suffix == "pcapng" else PcapWriter(str(path), endianness=">" if "big" in suffix else "<")
    with writer:
        for frame in frames:
            writer.write(frame)
    assert_same(packets(path), frames)
