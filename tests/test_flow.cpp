#include "harness.hpp"
#include "packetloom/analysis.hpp"
#include "scenarios.hpp"

using namespace packetloom;
using namespace packetloom::synth;

namespace {

const Endpoint client{v4(10, 0, 0, 1), 50000};
const Endpoint server{v4(10, 0, 0, 2), 443};

Analysis run(const Packets& packets, const AnalysisOptions& options = {}) {
  return analyze(parse_capture(write_pcapng(packets)), options);
}

TcpSession session_in(Packets& packets) {
  return TcpSession(packets, client, server, default_start, 1000, 5000);
}

}

TEST("flow/tls connection from start to close") {
  Packets packets;
  Random random(5);
  add_https_visit(packets, client, server, default_start, "www.example.com", 5000, random);
  const Analysis analysis = run(packets);
  CHECK_EQUAL(analysis.flows.size(), std::size_t{1});
  const Flow& flow = analysis.flows[0];
  CHECK(flow.state == FlowState::closed);
  CHECK(flow.application == Application::tls);
  CHECK_EQUAL(flow.tls->server_name, "www.example.com");
  CHECK_EQUAL(flow.server.payload_bytes, std::uint64_t{5000});
  CHECK_EQUAL(flow.server.stream.delivered_bytes, std::uint64_t{5000});
  CHECK_EQUAL(flow.client.address.to_string(), "10.0.0.1");
}

TEST("flow/client hello split and reordered over tcp segments") {
  Packets packets;
  HelloOptions options;
  options.server_name = "split.example.com";
  options.padding = 3000;
  session_in(packets).handshake().client_sends(client_hello(options));
  std::swap(packets[3].data, packets[5].data);
  CHECK_EQUAL(run(packets).flows[0].tls->server_name, "split.example.com");
}

TEST("flow/handshake outcomes") {
  Packets refused{{0, tcp_frame(client, server, {1, 0, tcp_flag::syn, 1, {}})},
                  {1, tcp_frame(server, client, {0, 2, tcp_flag::rst | tcp_flag::ack, 0, {}})}};
  CHECK(run(refused).flows[0].state == FlowState::refused);
  Packets half{{0, tcp_frame(client, server, {1, 0, tcp_flag::syn, 1, {}})},
               {1, tcp_frame(server, client, {0, 2, tcp_flag::syn | tcp_flag::ack, 0, {}})}};
  CHECK(run(half).flows[0].state == FlowState::half_open);
  half.push_back({2, tcp_frame(client, server, {2, 0, tcp_flag::rst, 0, {}})});
  CHECK(run(half).flows[0].state == FlowState::reset);
  CHECK(!run(half).flows[0].handshake_seen);
}

TEST("flow/reused ports become a new flow and repeated syns do not") {
  Packets packets;
  session_in(packets).handshake().close();
  TcpSession(packets, client, server, default_start + 10 * second, 9000, 9500).handshake();
  CHECK_EQUAL(run(packets).flows.size(), std::size_t{2});
  const Bytes syn = tcp_frame(client, server, {1, 0, tcp_flag::syn, 1, {}});
  CHECK_EQUAL(run({{0, syn}, {second, syn}, {3 * second, syn}}).flows.size(), std::size_t{1});
}

TEST("flow/server is recognised when the start is missing") {
  const Packets packets{{0, tcp_frame(server, client, {1, 1, tcp_flag::ack, 1, {}}, Bytes(4, 1))}};
  const Analysis analysis = run(packets);
  CHECK_EQUAL(analysis.flows[0].client.port, std::uint16_t{50000});
  CHECK(analysis.flows[0].state == FlowState::midstream);
}

TEST("flow/idle udp becomes a new flow") {
  const Bytes data = udp_frame(client, {server.address, 9999}, Bytes(4, 1));
  CHECK_EQUAL(run({{0, data}, {60 * second, data}, {200 * second, data}}).flows.size(), std::size_t{2});
}

TEST("flow/dns lookups are paired over udp and tcp") {
  const Analysis analysis = run(assorted_protocols(default_start));
  CHECK_EQUAL(analysis.dns.size(), std::size_t{2});
  CHECK_EQUAL(analysis.dns[0].name, "ipv6.example.org");
  CHECK_EQUAL(analysis.dns[0].answers[0].data, "2001:db8:0:1::10");
  CHECK(analysis.dns[1].transport == Transport::tcp);
  CHECK_EQUAL(analysis.dns[1].answers[0].data, "192.0.2.9");
  CHECK(analysis.dns[1].response_ns > analysis.dns[1].query_ns);
  CHECK_EQUAL(analysis.vlan_packets, std::uint64_t{2});
  CHECK_EQUAL(analysis.fragments, std::uint64_t{2});
}

TEST("flow/icmp rejection marks the udp flow") {
  const Analysis analysis = run(assorted_protocols(default_start));
  std::size_t rejected = 0;
  for (const Flow& flow : analysis.flows) {
    rejected += flow.rejected_by_icmp ? 1u : 0u;
  }
  CHECK_EQUAL(rejected, std::size_t{1});
}

TEST("flow/the flow limit counts what was left out") {
  AnalysisOptions options;
  options.max_flows = 10;
  const Analysis analysis = run(port_scan(default_start, 100, 50), options);
  CHECK_EQUAL(analysis.flows.size(), std::size_t{10});
  CHECK_EQUAL(analysis.untracked_packets, std::uint64_t{80});
  CHECK_EQUAL(analysis.packets, std::uint64_t{100});
}

TEST("flow/timeline adds up to the capture") {
  const Packets packets = browsing(Random(3), default_start, 20);
  const Analysis analysis = run(packets);
  std::uint64_t count = 0;
  std::uint64_t bytes = 0;
  for (const TimelineBucket& bucket : analysis.timeline.buckets) {
    count += bucket.packets;
    bytes += bucket.tcp_bytes + bucket.udp_bytes + bucket.other_bytes;
  }
  CHECK_EQUAL(count, packets.size());
  CHECK_EQUAL(bytes, analysis.wire_bytes);
  CHECK(analysis.timeline.buckets.size() <= 121);
}

TEST("flow/empty capture") {
  const Analysis analysis = run({});
  CHECK_EQUAL(analysis.packets, std::uint64_t{0});
  CHECK(analysis.timeline.buckets.empty());
  CHECK(analysis.findings.empty());
}
