#include <cmath>

#include "harness.hpp"
#include "packetloom/analysis.hpp"
#include "scenarios.hpp"

using namespace packetloom;
using namespace packetloom::synth;

namespace {

Analysis run(const Packets& packets, const DetectorOptions& detectors = {}) {
  AnalysisOptions options;
  options.detectors = detectors;
  return analyze(parse_capture(write_pcap(packets)), options);
}

double evidence(const Finding& finding, std::string_view name) {
  for (const Evidence& item : finding.evidence) {
    if (item.name == name) {
      return item.value;
    }
  }
  return std::nan("");
}

const Finding& only(const Analysis& analysis, FindingKind kind) {
  CHECK_EQUAL(analysis.findings.size(), std::size_t{1});
  CHECK(analysis.findings[0].kind == kind);
  return analysis.findings[0];
}

Packets repeated_visits(Random random, std::size_t count, std::int64_t shortest, std::int64_t longest) {
  Packets packets;
  std::int64_t now = default_start;
  for (std::size_t i = 0; i < count; ++i) {
    const Endpoint client{v4(10, 0, 0, 9), static_cast<std::uint16_t>(40000 + i)};
    add_https_visit(packets, client, {v4(203, 0, 113, 5), 443}, now, "shop.example.com", 900, random);
    now += random.between(shortest, longest);
  }
  return packets;
}

}

TEST("detect/ordinary browsing stays quiet") {
  for (const std::uint64_t seed : {1, 2, 3, 4, 5}) {
    const Analysis analysis = run(browsing(Random(seed), default_start, 150));
    CHECK_EQUAL(analysis.findings.size(), std::size_t{0});
  }
}

TEST("detect/port scan with open ports") {
  const Analysis analysis = run(port_scan(default_start, 1, 200));
  const Finding& finding = only(analysis, FindingKind::port_scan);
  CHECK_EQUAL(evidence(finding, "distinct_ports_in_window"), 200.0);
  CHECK_EQUAL(evidence(finding, "accepted"), 2.0);
  CHECK_EQUAL(evidence(finding, "refused"), 198.0);
  CHECK_EQUAL(finding.samples[0], "22 open");
  CHECK_EQUAL(finding.source, "10.20.0.66");
  CHECK_EQUAL(finding.target, "10.20.0.5");
  CHECK_EQUAL(finding.flow_count, std::uint64_t{200});
  CHECK_EQUAL(finding.flow_ids.size(), std::size_t{50});
}

TEST("detect/port scan threshold and window") {
  CHECK(run(port_scan(default_start, 1000, 19)).findings.empty());
  CHECK_EQUAL(run(port_scan(default_start, 1000, 20)).findings.size(), std::size_t{1});
  DetectorOptions narrow;
  narrow.scan_window_seconds = 0.1;
  CHECK(run(port_scan(default_start, 1000, 100), narrow).findings.empty());
}

TEST("detect/udp and stealth scans") {
  Packets udp;
  Packets stealth;
  for (std::uint16_t port = 1000; port < 1040; ++port) {
    const Endpoint source{v4(10, 0, 0, 1), 40000};
    const Endpoint target{v4(10, 0, 0, 2), port};
    udp.push_back({default_start + port * millisecond, udp_frame(source, target, Bytes(4, 0))});
    stealth.push_back({default_start + port * millisecond, tcp_frame(source, target, {1, 0, tcp_flag::fin, 1, {}})});
  }
  const Analysis udp_analysis = run(udp);
  CHECK(only(udp_analysis, FindingKind::port_scan).summary.find("UDP") != std::string::npos);
  const Analysis stealth_analysis = run(stealth);
  CHECK(only(stealth_analysis, FindingKind::port_scan).summary.find("stealth") != std::string::npos);
}

TEST("detect/passive data connections are not a scan") {
  Packets packets;
  for (std::uint16_t i = 0; i < 60; ++i) {
    TcpSession session(packets, {v4(10, 0, 0, 1), static_cast<std::uint16_t>(50000 + i)},
                       {v4(10, 0, 0, 2), static_cast<std::uint16_t>(30000 + i)}, default_start + i * 100 * millisecond, 1, 1);
    session.handshake().server_sends(Bytes(100, 1)).close();
  }
  CHECK(run(packets).findings.empty());
}

TEST("detect/host sweep") {
  const Analysis analysis = run(host_sweep(default_start, 445, 60));
  const Finding& finding = only(analysis, FindingKind::host_sweep);
  CHECK_EQUAL(evidence(finding, "distinct_hosts_in_window"), 60.0);
  CHECK_EQUAL(finding.target, "port 445");
  CHECK(run(host_sweep(default_start, 445, 19)).findings.empty());
}

TEST("detect/syn flood") {
  const Analysis analysis = run(syn_flood(Random(8), default_start, 1500));
  const Finding& finding = only(analysis, FindingKind::syn_flood);
  CHECK_EQUAL(evidence(finding, "syns_in_window"), 1500.0);
  CHECK_EQUAL(evidence(finding, "completed_share"), 0.0);
  CHECK_EQUAL(finding.target, "10.20.0.5:443");
  CHECK(finding.severity == Severity::high);
  CHECK(run(syn_flood(Random(8), default_start, 4000)).findings[0].severity == Severity::critical);
  CHECK(run(syn_flood(Random(8), default_start, 199)).findings.empty());
}

TEST("detect/busy server with completed handshakes is not a flood") {
  Packets packets;
  for (std::uint32_t i = 0; i < 400; ++i) {
    TcpSession session(packets, {v4(10, 0, static_cast<std::uint8_t>(i / 200), static_cast<std::uint8_t>(i % 200)), 50000},
                       {v4(10, 1, 0, 2), 443}, default_start + i * 10 * millisecond, i, i);
    session.handshake().client_sends(Bytes(80, 1)).server_sends(Bytes(100, 1)).close();
  }
  CHECK(run(packets).findings.empty());
}

TEST("detect/dns tunnel") {
  const Analysis analysis = run(dns_tunnel(Random(6), default_start, 80));
  const Finding& finding = only(analysis, FindingKind::dns_tunnel);
  CHECK_EQUAL(finding.target, "relay-lab.example");
  CHECK_EQUAL(evidence(finding, "distinct_names"), 80.0);
  CHECK_EQUAL(evidence(finding, "txt_or_null_share"), 1.0);
  CHECK(evidence(finding, "mean_entropy") > 4.0);
  CHECK(finding.severity == Severity::high);
}

TEST("detect/reverse lookups are not a tunnel") {
  Packets packets;
  Random random(4);
  for (std::uint16_t i = 0; i < 60; ++i) {
    std::string name;
    for (int digit = 0; digit < 32; ++digit) {
      name += random.text(1, "0123456789abcdef") + ".";
    }
    packets.push_back({default_start + i * second, udp_frame({v4(10, 0, 0, 1), 40000}, {v4(10, 0, 0, 2), 53}, dns_query(i, name + "ip6.arpa", 12))});
  }
  CHECK(run(packets).findings.empty());
}

TEST("detect/registered domain") {
  CHECK_EQUAL(registered_domain("a.b.example.com"), "example.com");
  CHECK_EQUAL(registered_domain("a.b.example.co.uk"), "example.co.uk");
  CHECK_EQUAL(registered_domain("co.uk"), "co.uk");
  CHECK_EQUAL(registered_domain("localhost"), "localhost");
  CHECK_EQUAL(registered_domain("a\\.b.example.com"), "example.com");
}

TEST("detect/beacon with jitter") {
  const Analysis analysis = run(beacon(Random(7), default_start, 20, 30 * second, 0.1));
  const Finding& finding = only(analysis, FindingKind::beacon);
  CHECK_EQUAL(evidence(finding, "contacts"), 20.0);
  CHECK(std::abs(evidence(finding, "median_interval") - 30.0) < 3.0);
  CHECK(evidence(finding, "jitter") < 0.1);
  CHECK(run(beacon(Random(7), default_start, 7, 30 * second, 0.0)).findings.empty());
}

TEST("detect/beacon inside one long connection") {
  Packets packets;
  TcpSession session(packets, {v4(10, 0, 0, 1), 50000}, {v4(203, 0, 113, 9), 4444}, default_start, 1, 1);
  session.handshake();
  for (int i = 0; i < 12; ++i) {
    session.wait(20 * second).client_sends(Bytes(64, 1)).server_sends(Bytes(16, 1));
  }
  const Analysis analysis = run(packets);
  CHECK_EQUAL(evidence(only(analysis, FindingKind::beacon), "contacts"), 13.0);
}

TEST("detect/irregular visits and steady streams are not beacons") {
  CHECK(run(repeated_visits(Random(21), 40, 6 * second, 300 * second)).findings.empty());
  Packets stream;
  for (int i = 0; i < 2000; ++i) {
    stream.push_back({default_start + i * 50 * millisecond, udp_frame({v4(10, 0, 0, 1), 5004}, {v4(10, 0, 0, 2), 5004}, Bytes(160, 1))});
  }
  CHECK(run(stream).findings.empty());
}

TEST("detect/time synchronisation is only a low finding") {
  Packets packets;
  for (int i = 0; i < 12; ++i) {
    packets.push_back({default_start + i * 64 * second, udp_frame({v4(10, 0, 0, 1), 123}, {v4(10, 0, 0, 2), 123}, Bytes(48, 1))});
  }
  const Analysis analysis = run(packets);
  CHECK(only(analysis, FindingKind::beacon).severity == Severity::low);
}

TEST("detect/conflicting overlap") {
  const Analysis analysis = run(overlapping_stream(default_start));
  const Finding& finding = only(analysis, FindingKind::stream_conflict);
  CHECK_EQUAL(evidence(finding, "client_conflicting_bytes"), 5.0);
  CHECK_EQUAL(analysis.flows[0].client.stream.delivered_bytes, std::uint64_t{36});
}

TEST("detect/mixed incident capture") {
  const Analysis analysis = run(incident_day());
  std::vector<FindingKind> kinds;
  for (const Finding& finding : analysis.findings) {
    kinds.push_back(finding.kind);
  }
  const Finding& flood = analysis.findings.front();
  CHECK_EQUAL(flood.flow_count, std::uint64_t{4000});
  CHECK_EQUAL(evidence(flood, "syns_total"), 4000.0);
  CHECK(flood.last_ns - flood.first_ns < 9 * second);
  CHECK_EQUAL(evidence(analysis.findings[2], "probes"), 120.0);
  CHECK(kinds == std::vector<FindingKind>({FindingKind::syn_flood, FindingKind::port_scan, FindingKind::host_sweep,
                                           FindingKind::dns_tunnel, FindingKind::beacon, FindingKind::stream_conflict}));
}
