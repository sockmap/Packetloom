#include "packetloom/report.hpp"

#include <algorithm>
#include <chrono>
#include <format>
#include <numeric>
#include <set>

#include "packetloom/json_writer.hpp"

namespace packetloom {
namespace {

constexpr std::int64_t nanoseconds_per_microsecond = 1000;

std::int64_t to_microseconds(std::int64_t time_ns) {
  return time_ns / nanoseconds_per_microsecond;
}

template <typename Items, typename Write>
void write_array(JsonWriter& json, std::string_view name, const Items& items, Write write) {
  json.key(name).begin_array();
  for (const auto& item : items) {
    write(item);
  }
  json.end_array();
}

void write_strings(JsonWriter& json, std::string_view name, const std::vector<std::string>& items) {
  write_array(json, name, items, [&json](const std::string& item) { json.value(item); });
}

void write_capture(JsonWriter& json, const Analysis& analysis, const ReportOptions& options) {
  json.key("capture").begin_object();
  json.field("file", options.file_name);
  json.field("format", format_name(analysis.format));
  json.field("file_bytes", analysis.file_bytes);
  json.field("packets", analysis.packets);
  json.field("wire_bytes", analysis.wire_bytes);
  json.field("first_us", to_microseconds(analysis.first_ns));
  json.field("last_us", to_microseconds(analysis.last_ns));
  json.field("vlan_packets", analysis.vlan_packets);
  json.field("fragments", analysis.fragments);
  json.field("bad_header_checksums", analysis.bad_header_checksums);
  json.field("untracked_packets", analysis.untracked_packets);
  json.end_object();
}

void write_protocols(JsonWriter& json, const Analysis& analysis) {
  json.key("protocols").begin_array();
  for (const auto& [name, totals] : analysis.protocols) {
    json.begin_object().field("name", name).field("packets", totals.packets).field("bytes", totals.bytes).end_object();
  }
  json.end_array();
}

void write_problems(JsonWriter& json, const Analysis& analysis) {
  write_array(json, "issues", analysis.issues, [&json](const CaptureIssue& issue) {
    json.begin_object().field("offset", issue.offset).field("message", issue.message).end_object();
  });
  json.key("decode_problems").begin_array();
  for (const auto& [name, count] : analysis.decode_problems) {
    json.begin_object().field("name", name).field("packets", count).end_object();
  }
  json.end_array();
}

void write_timeline(JsonWriter& json, const Timeline& timeline) {
  json.key("timeline").begin_object();
  json.field("start_us", to_microseconds(timeline.start_ns));
  json.field("bucket_us", static_cast<double>(timeline.bucket_ns) / 1000.0);
  write_array(json, "buckets", timeline.buckets, [&json](const TimelineBucket& bucket) {
    json.begin_object();
    json.field("packets", bucket.packets);
    json.field("tcp", bucket.tcp_bytes);
    json.field("udp", bucket.udp_bytes);
    json.field("other", bucket.other_bytes);
    json.end_object();
  });
  json.end_object();
}

void write_hosts(JsonWriter& json, const Analysis& analysis, std::size_t limit) {
  json.key("hosts").begin_array();
  for (std::size_t i = 0; i < std::min(limit, analysis.hosts.size()); ++i) {
    const HostTotals& host = analysis.hosts[i];
    json.begin_object();
    json.field("address", host.address.to_string());
    json.field("sent_packets", host.sent_packets);
    json.field("sent_bytes", host.sent_bytes);
    json.field("received_packets", host.received_packets);
    json.field("received_bytes", host.received_bytes);
    json.end_object();
  }
  json.end_array();
}

const char* limit_name(LimitKind limit) {
  return limit == LimitKind::at_least ? "at_least" : "at_most";
}

void write_finding(JsonWriter& json, const Finding& finding) {
  json.begin_object();
  json.field("id", finding.id);
  json.field("kind", finding_kind_name(finding.kind));
  json.field("severity", severity_name(finding.severity));
  json.field("title", finding.title);
  json.field("summary", finding.summary);
  json.field("source", finding.source);
  json.field("target", finding.target);
  json.field("first_us", to_microseconds(finding.first_ns));
  json.field("last_us", to_microseconds(finding.last_ns));
  write_array(json, "evidence", finding.evidence, [&json](const Evidence& evidence) {
    json.begin_object().field("name", evidence.name).field("value", evidence.value);
    json.key("threshold");
    evidence.threshold ? json.value(*evidence.threshold) : json.null();
    json.key("limit");
    evidence.threshold ? json.value(limit_name(evidence.limit)) : json.null();
    json.field("unit", evidence.unit).end_object();
  });
  write_strings(json, "samples", finding.samples);
  json.field("flow_count", finding.flow_count);
  write_array(json, "flow_ids", finding.flow_ids, [&json](std::uint64_t id) { json.value(id); });
  json.end_object();
}

void write_side(JsonWriter& json, std::string_view name, const FlowSide& side, bool stream) {
  json.key(name).begin_object();
  json.field("address", side.address.to_string());
  json.field("port", side.port);
  json.field("packets", side.packets);
  json.field("bytes", side.bytes);
  json.field("payload_bytes", side.payload_bytes);
  if (stream) {
    json.key("stream").begin_object();
    json.field("delivered_bytes", side.stream.delivered_bytes);
    json.field("retransmitted_bytes", side.stream.retransmitted_bytes);
    json.field("conflicting_bytes", side.stream.conflicting_bytes);
    json.field("out_of_order_segments", side.stream.out_of_order_segments);
    json.field("rejected_segments", side.stream.rejected_segments);
    json.field("gaps", side.stream.gaps);
    json.field("missing_bytes", side.stream.missing_bytes);
    json.end_object();
  }
  json.end_object();
}

void write_tls(JsonWriter& json, const TlsClientHello& hello) {
  json.key("tls").begin_object();
  json.field("server_name", hello.server_name);
  write_strings(json, "alpn", hello.application_protocols);
  json.field("highest_version", tls_version_name(hello.highest_version));
  json.field("cipher_suites", hello.cipher_suite_count);
  json.field("encrypted_client_hello", hello.encrypted_client_hello);
  json.end_object();
}

void write_flow(JsonWriter& json, const Flow& flow) {
  const bool stream = flow.transport == Transport::tcp;
  json.begin_object();
  json.field("id", flow.id);
  json.field("transport", transport_name(flow.transport));
  json.field("state", flow_state_name(flow.state));
  json.field("application", application_name(flow.application));
  json.field("first_us", to_microseconds(flow.first_ns));
  json.field("last_us", to_microseconds(flow.last_ns));
  write_side(json, "client", flow.client, stream);
  write_side(json, "server", flow.server, stream);
  if (flow.tls) {
    write_tls(json, *flow.tls);
  }
  json.end_object();
}

std::set<std::uint64_t> select_flows(const Analysis& analysis, std::size_t limit) {
  std::set<std::uint64_t> selected;
  for (const Finding& finding : analysis.findings) {
    for (const std::uint64_t id : finding.flow_ids) {
      if (selected.size() < limit) {
        selected.insert(id);
      }
    }
  }
  std::vector<std::uint64_t> order(analysis.flows.size());
  std::iota(order.begin(), order.end(), std::uint64_t{0});
  std::stable_sort(order.begin(), order.end(), [&analysis](std::uint64_t left, std::uint64_t right) {
    const Flow& a = analysis.flows[left];
    const Flow& b = analysis.flows[right];
    return a.client.bytes + a.server.bytes > b.client.bytes + b.server.bytes;
  });
  for (const std::uint64_t id : order) {
    if (selected.size() >= limit) {
      break;
    }
    selected.insert(id);
  }
  return selected;
}

void write_optional_time(JsonWriter& json, std::string_view name, const std::optional<std::int64_t>& time) {
  json.key(name);
  time ? json.value(to_microseconds(*time)) : json.null();
}

void write_dns(JsonWriter& json, const DnsTransaction& transaction) {
  json.begin_object();
  json.field("flow_id", transaction.flow_id);
  json.field("transport", transport_name(transaction.transport));
  json.field("client", transaction.client.to_string());
  json.field("server", transaction.server.to_string());
  json.field("id", transaction.id);
  json.field("name", transaction.name);
  json.field("type", dns_type_name(transaction.type));
  write_optional_time(json, "query_us", transaction.query_ns);
  write_optional_time(json, "response_us", transaction.response_ns);
  json.field("response_code", transaction.response_ns ? dns_response_code_name(transaction.response_code) : "");
  write_array(json, "answers", transaction.answers, [&json](const DnsRecord& record) {
    json.begin_object();
    json.field("name", record.name);
    json.field("type", dns_type_name(record.type));
    json.field("ttl", record.ttl);
    json.field("data", record.data);
    json.end_object();
  });
  json.end_object();
}

std::string describe_limit(const Evidence& evidence) {
  const char* wording = evidence.limit == LimitKind::at_least ? "at least" : "at most";
  return std::format("  (limit: {} {:g})", wording, *evidence.threshold);
}

std::string tcp_flag_text(std::uint8_t flags) {
  constexpr std::string_view letters = "FSRPAUEC";
  std::string text;
  for (std::size_t i = 0; i < letters.size(); ++i) {
    if ((flags & (1u << i)) != 0) {
      text += letters[i];
    }
  }
  return text;
}

void write_packet_transport(JsonWriter& json, const DecodedPacket& packet) {
  json.field("transport", transport_name(packet.transport));
  if (packet.transport == Transport::tcp || packet.transport == Transport::udp) {
    json.field("source_port", packet.source_port);
    json.field("destination_port", packet.destination_port);
  }
  if (packet.transport == Transport::tcp) {
    json.field("sequence", packet.tcp.sequence);
    json.field("acknowledgement", packet.tcp.acknowledgement);
    json.field("window", packet.tcp.window);
    json.field("flags", tcp_flag_text(packet.tcp.flags));
  }
  if (packet.transport == Transport::icmp || packet.transport == Transport::icmpv6) {
    json.field("icmp_type", packet.icmp.type);
    json.field("icmp_code", packet.icmp.code);
  }
  json.field("payload_length", packet.payload_wire_length);
}

}

std::string analysis_to_json(const Analysis& analysis, const ReportOptions& options) {
  JsonWriter json(options.pretty);
  json.begin_object();
  json.field("schema", "packetloom/1");
  write_capture(json, analysis, options);
  write_protocols(json, analysis);
  write_problems(json, analysis);
  write_timeline(json, analysis.timeline);
  write_hosts(json, analysis, options.max_hosts);
  write_array(json, "findings", analysis.findings, [&json](const Finding& finding) { write_finding(json, finding); });
  write_array(json, "flows", select_flows(analysis, options.max_flows),
              [&json, &analysis](std::uint64_t id) { write_flow(json, analysis.flows[id]); });
  json.key("dns").begin_array();
  for (std::size_t i = 0; i < std::min(options.max_dns, analysis.dns.size()); ++i) {
    write_dns(json, analysis.dns[i]);
  }
  json.end_array();
  json.key("totals").begin_object();
  json.field("hosts", analysis.hosts.size());
  json.field("flows", analysis.flows.size());
  json.field("dns", analysis.dns.size());
  json.field("findings", analysis.findings.size() + analysis.omitted_findings);
  json.end_object();
  json.end_object();
  return json.text();
}

std::string packet_to_json(const CapturedPacket& captured, const DecodedPacket& packet) {
  JsonWriter json(false);
  json.begin_object();
  json.field("number", captured.number);
  json.field("time_ns", std::to_string(captured.timestamp_ns));
  json.field("captured_length", captured.data.size());
  json.field("original_length", captured.original_length);
  if (packet.ethernet) {
    json.field("source_mac", packet.ethernet->source.to_string());
    json.field("destination_mac", packet.ethernet->destination.to_string());
  }
  json.key("vlans").begin_array();
  for (std::uint8_t i = 0; i < packet.vlan_count; ++i) {
    json.value(packet.vlan_ids[i]);
  }
  json.end_array();
  if (packet.has_ip) {
    json.field("source", packet.source.to_string());
    json.field("destination", packet.destination.to_string());
    json.field("hop_limit", packet.hop_limit);
    json.field("ip_protocol", packet.ip_protocol);
    json.field("fragment", packet.fragment);
    json.field("header_checksum_valid", packet.header_checksum_valid);
    write_packet_transport(json, packet);
  }
  json.field("problem", problem_name(packet.problem));
  json.end_object();
  return json.text();
}

std::string format_time(std::int64_t time_ns) {
  const std::chrono::sys_time<std::chrono::milliseconds> time{std::chrono::milliseconds(time_ns / 1'000'000)};
  return std::format("{:%Y-%m-%d %H:%M:%S} UTC", time);
}

std::string analysis_to_text(const Analysis& analysis, const ReportOptions& options) {
  const double duration = static_cast<double>(analysis.last_ns - analysis.first_ns) / 1e9;
  std::string text = std::format("{}  {}  {} packets  {} bytes on the wire  {:.3f} s\n", options.file_name,
                                 format_name(analysis.format), analysis.packets, analysis.wire_bytes, duration);
  if (analysis.packets > 0) {
    text += std::format("from {} to {}\n", format_time(analysis.first_ns), format_time(analysis.last_ns));
  }
  text += std::format("{} hosts  {} flows  {} dns lookups\n\nProtocols\n", analysis.hosts.size(),
                      analysis.flows.size(), analysis.dns.size());
  for (const auto& [name, totals] : analysis.protocols) {
    text += std::format("  {:<10} {:>10} packets {:>14} bytes\n", name, totals.packets, totals.bytes);
  }
  text += std::format("\nFindings: {}\n", analysis.findings.size() + analysis.omitted_findings);
  for (const Finding& finding : analysis.findings) {
    text += std::format("  [{}] {}\n      {}\n", severity_name(finding.severity), finding.title, finding.summary);
    for (const Evidence& evidence : finding.evidence) {
      const std::string limit = evidence.threshold ? describe_limit(evidence) : "";
      text += std::format("      {:<26} {:.6g}{}{}{}\n", evidence.name, evidence.value,
                          evidence.unit.empty() ? "" : " ", evidence.unit, limit);
    }
  }
  if (!analysis.issues.empty()) {
    text += std::format("\nFile problems: {}\n", analysis.issues.size());
    for (std::size_t i = 0; i < std::min<std::size_t>(analysis.issues.size(), 10); ++i) {
      text += std::format("  at byte {}: {}\n", analysis.issues[i].offset, analysis.issues[i].message);
    }
  }
  for (const auto& [name, count] : analysis.decode_problems) {
    text += std::format("  {} packets with {}\n", count, name);
  }
  return text;
}

}
