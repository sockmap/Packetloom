import random
import ssl

from conftest import run_tool
from scapy.all import DNS, DNSQR, DNSRR, IP, TCP, UDP, Ether, Raw, wrpcap

CLIENT, SERVER = "192.0.2.10", "192.0.2.20"


def tcp_frames(chunks, base, sport=50000, dport=443):
    link = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=CLIENT, dst=SERVER)
    frames = [link / TCP(sport=sport, dport=dport, flags="S", seq=(base - 1) % 2**32)]
    for offset, data in chunks:
        frames.append(link / TCP(sport=sport, dport=dport, flags="PA", seq=(base + offset) % 2**32, ack=1) / Raw(data))
    return frames


def openssl_client_hello(server_name, protocols):
    context = ssl.create_default_context()
    context.set_alpn_protocols(protocols)
    outgoing = ssl.MemoryBIO()
    connection = context.wrap_bio(ssl.MemoryBIO(), outgoing, server_hostname=server_name)
    try:
        connection.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return outgoing.read()


def test_real_openssl_client_hello(tmp_path, analyze):
    hello = openssl_client_hello("openssl.example.com", ["h2", "http/1.1"])
    chunks = [(offset, hello[offset : offset + 90]) for offset in range(0, len(hello), 90)]
    random.Random(4).shuffle(chunks)
    path = tmp_path / "hello.pcap"
    wrpcap(str(path), tcp_frames(chunks, 4_294_967_200))
    flow = analyze(path)["flows"][0]
    assert flow["application"] == "tls"
    assert flow["tls"]["server_name"] == "openssl.example.com"
    assert flow["tls"]["alpn"] == ["h2", "http/1.1"]
    assert flow["tls"]["highest_version"] == "TLS 1.3"


def test_shuffled_stream_is_rebuilt(tmp_path):
    rng = random.Random(7)
    stream = rng.randbytes(200_000)
    chunks, offset = [], 0
    while offset < len(stream):
        length = rng.randrange(1, 1400)
        start = max(0, offset - rng.choice([0, 0, 40]))
        chunks.append((start, stream[start : offset + length]))
        offset += length
    for index in range(0, len(chunks), 8):
        window = chunks[index : index + 8]
        rng.shuffle(window)
        chunks[index : index + 8] = window
    path, output = tmp_path / "stream.pcap", tmp_path / "stream.bin"
    wrpcap(str(path), tcp_frames(chunks, 4_294_900_000, dport=9000))
    result = run_tool("packetloom", "extract", path, "--flow", 0, "--side", "client", "--output", output)
    assert result.returncode == 0, result.stderr
    assert output.read_bytes() == stream


def test_dns_built_by_scapy(tmp_path, analyze):
    link = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    question = DNSQR(qname="www.example.org", qtype="A")
    answers = [
        DNSRR(rrname="www.example.org", type="CNAME", ttl=30, rdata="web.example.org"),
        DNSRR(rrname="web.example.org", type="A", ttl=60, rdata="198.51.100.4"),
        DNSRR(rrname="web.example.org", type="TXT", ttl=60, rdata=["hello", "loom"]),
    ]
    frames = [
        link / IP(src=CLIENT, dst=SERVER) / UDP(sport=40000, dport=53) / DNS(id=5, rd=1, qd=question),
        link / IP(src=SERVER, dst=CLIENT) / UDP(sport=53, dport=40000) / DNS(id=5, qr=1, qd=question, an=answers),
    ]
    path = tmp_path / "dns.pcap"
    wrpcap(str(path), frames)
    lookup = analyze(path)["dns"][0]
    assert lookup["name"] == "www.example.org"
    assert lookup["response_code"] == "NOERROR"
    assert [answer["data"] for answer in lookup["answers"]] == ["web.example.org", "198.51.100.4", "helloloom"]
    assert [answer["ttl"] for answer in lookup["answers"]] == [30, 60, 60]


def test_findings_in_incident_capture(captures, analyze):
    report = analyze(captures / "incident-day.pcapng")
    kinds = {finding["kind"] for finding in report["findings"]}
    assert kinds == {"syn_flood", "port_scan", "host_sweep", "dns_tunnel", "beacon", "stream_conflict"}
    known = {flow["id"] for flow in report["flows"]}
    for finding in report["findings"]:
        assert finding["evidence"]
        assert set(finding["flow_ids"]) <= known


def test_exit_codes(captures, tmp_path):
    sample = captures / "port-scan.pcap"
    broken = tmp_path / "broken.pcap"
    broken.write_bytes(b"not a capture")
    assert run_tool("packetloom", "analyze", sample).returncode == 0
    assert run_tool("packetloom", "analyze", sample, "--fail-on-findings").returncode == 3
    assert run_tool("packetloom", "analyze", captures / "browsing.pcap", "--fail-on-findings").returncode == 0
    assert run_tool("packetloom", "analyze", broken).returncode == 1
    assert run_tool("packetloom", "analyze", tmp_path / "missing.pcap").returncode == 1
    assert run_tool("packetloom", "analyze").returncode == 2
    assert run_tool("packetloom", "analyze", sample, "--scan-ports", "many").returncode == 2
    assert run_tool("packetloom", "analyze", sample, "--scan-ports", "-4").returncode == 2
    assert run_tool("packetloom", "analyze", sample, "--beacon-jitter", "nan").returncode == 2
    assert run_tool("packetloom", "nonsense").returncode == 2
    assert run_tool("packetloom", "extract", sample, "--flow", 99999, "--side", "client", "--output", tmp_path / "x").returncode == 1
    assert run_tool("packetloom", "help").returncode == 0


def test_truncated_file_is_still_analysed(captures, tmp_path, analyze):
    whole = (captures / "port-scan.pcap").read_bytes()
    path = tmp_path / "zażółć cut.pcap"
    path.write_bytes(whole[: len(whole) // 2])
    report = analyze(path)
    assert report["capture"]["file"] == path.name
    assert report["issues"][0]["message"].endswith("truncated")
    assert report["capture"]["packets"] > 100


def test_detector_options_change_the_result(captures, analyze):
    assert analyze(captures / "port-scan.pcap", "--scan-ports", 500)["findings"] == []
    assert analyze(captures / "beacon.pcapng", "--beacon-interval", 60)["findings"] == []
