#include <format>
#include <map>
#include <set>
#include <tuple>

#include "detect_common.hpp"
#include "packetloom/detectors.hpp"

namespace packetloom {
namespace {

constexpr std::size_t max_samples = 20;

enum class ProbeStyle { none, syn, connect, stealth, udp };

struct ProbeGroup {
  std::vector<const Flow*> flows;
  std::size_t refused = 0;
  std::size_t unanswered = 0;
  std::size_t accepted = 0;
  std::map<ProbeStyle, std::size_t> styles;
};

const char* style_name(ProbeStyle style) {
  switch (style) {
    case ProbeStyle::syn:
      return "TCP SYN";
    case ProbeStyle::connect:
      return "TCP connect";
    case ProbeStyle::stealth:
      return "TCP stealth (no SYN or ACK)";
    default:
      return "UDP";
  }
}

ProbeStyle classify(const Flow& flow) {
  if (flow.transport == Transport::udp) {
    return flow.server.packets == 0 || flow.rejected_by_icmp ? ProbeStyle::udp : ProbeStyle::none;
  }
  if (flow.transport != Transport::tcp || flow.client.payload_bytes > 0 || flow.server.payload_bytes > 0) {
    return ProbeStyle::none;
  }
  constexpr std::uint8_t handshake_flags = tcp_flag::syn | tcp_flag::ack | tcp_flag::rst;
  const std::uint8_t opening = flow.opening_flags & handshake_flags;
  if (opening == tcp_flag::syn) {
    return flow.handshake_seen ? ProbeStyle::connect : ProbeStyle::syn;
  }
  return opening == 0 ? ProbeStyle::stealth : ProbeStyle::none;
}

bool was_accepted(const Flow& flow) {
  constexpr std::uint8_t accepted = tcp_flag::syn | tcp_flag::ack;
  return flow.transport == Transport::tcp && (flow.server.flags_seen & accepted) == accepted &&
         flow.state != FlowState::refused;
}

void add_probe(ProbeGroup& group, const Flow& flow, ProbeStyle style) {
  group.flows.push_back(&flow);
  ++group.styles[style];
  if (was_accepted(flow)) {
    ++group.accepted;
  } else if (flow.server.packets > 0 || flow.rejected_by_icmp) {
    ++group.refused;
  } else {
    ++group.unanswered;
  }
}

ProbeStyle main_style(const ProbeGroup& group) {
  return std::max_element(group.styles.begin(), group.styles.end(),
                          [](const auto& left, const auto& right) { return left.second < right.second; })
      ->first;
}

ProbeGroup probes_during(const std::vector<const Flow*>& flows, const detail::Activity& activity) {
  ProbeGroup group;
  for (const Flow* flow : flows) {
    if (activity.contains(flow->first_ns)) {
      add_probe(group, *flow, classify(*flow));
    }
  }
  return group;
}

Finding describe_group(const ProbeGroup& group) {
  Finding finding;
  finding.first_ns = group.flows.front()->first_ns;
  finding.last_ns = group.flows.front()->last_ns;
  std::vector<std::uint64_t> ids;
  for (const Flow* flow : group.flows) {
    finding.first_ns = std::min(finding.first_ns, flow->first_ns);
    finding.last_ns = std::max(finding.last_ns, flow->last_ns);
    ids.push_back(flow->id);
  }
  detail::attach_flows(finding, ids);
  finding.evidence.push_back({"probes", static_cast<double>(group.flows.size()), std::nullopt, ""});
  finding.evidence.push_back({"refused", static_cast<double>(group.refused), std::nullopt, ""});
  finding.evidence.push_back({"unanswered", static_cast<double>(group.unanswered), std::nullopt, ""});
  finding.evidence.push_back({"accepted", static_cast<double>(group.accepted), std::nullopt, ""});
  finding.source = group.flows.front()->client.address.to_string();
  return finding;
}

std::vector<std::string> sample_ports(const ProbeGroup& group) {
  std::set<std::uint16_t> open;
  std::set<std::uint16_t> other;
  for (const Flow* flow : group.flows) {
    (was_accepted(*flow) ? open : other).insert(flow->server.port);
  }
  std::vector<std::string> samples;
  for (const std::uint16_t port : open) {
    if (samples.size() < max_samples) {
      samples.push_back(std::format("{} open", port));
    }
  }
  for (const std::uint16_t port : other) {
    if (samples.size() < max_samples && !open.contains(port)) {
      samples.push_back(std::to_string(port));
    }
  }
  return samples;
}

Severity scan_severity(std::size_t distinct, std::size_t threshold) {
  return distinct >= threshold * 5 ? Severity::high : Severity::medium;
}

}

std::vector<Finding> detect_port_scans(const std::vector<Flow>& flows, const DetectorOptions& options) {
  std::map<std::tuple<IpAddress, IpAddress, bool>, std::vector<const Flow*>> groups;
  for (const Flow& flow : flows) {
    const ProbeStyle style = classify(flow);
    if (style != ProbeStyle::none) {
      groups[{flow.client.address, flow.server.address, style == ProbeStyle::udp}].push_back(&flow);
    }
  }
  std::vector<Finding> findings;
  const std::int64_t window = detail::to_nanoseconds(options.scan_window_seconds);
  for (const auto& [key, probes] : groups) {
    std::vector<detail::TimedKey> events;
    for (const Flow* flow : probes) {
      events.push_back({flow->first_ns, flow->server.port});
    }
    const detail::Activity activity = detail::measure_distinct(std::move(events), window, options.scan_min_ports);
    const std::size_t distinct = activity.peak;
    if (distinct < options.scan_min_ports) {
      continue;
    }
    const ProbeGroup group = probes_during(probes, activity);
    Finding finding = describe_group(group);
    const char* style = style_name(main_style(group));
    finding.kind = FindingKind::port_scan;
    finding.severity = scan_severity(distinct, options.scan_min_ports);
    finding.title = "Port scan";
    finding.target = std::get<1>(key).to_string();
    finding.summary = std::format("{} probed {} different ports on {} within {:g} seconds using {} probes",
                                  finding.source, distinct, finding.target, options.scan_window_seconds, style);
    finding.evidence.insert(finding.evidence.begin(), {"distinct_ports_in_window", static_cast<double>(distinct),
                                                       static_cast<double>(options.scan_min_ports), ""});
    finding.samples = sample_ports(group);
    findings.push_back(std::move(finding));
  }
  return findings;
}

std::vector<Finding> detect_host_sweeps(const std::vector<Flow>& flows, const DetectorOptions& options) {
  std::map<std::pair<IpAddress, std::uint16_t>, std::vector<const Flow*>> groups;
  for (const Flow& flow : flows) {
    const ProbeStyle style = classify(flow);
    if (style != ProbeStyle::none && style != ProbeStyle::udp) {
      groups[{flow.client.address, flow.server.port}].push_back(&flow);
    }
  }
  std::vector<Finding> findings;
  const std::int64_t window = detail::to_nanoseconds(options.scan_window_seconds);
  for (const auto& [key, probes] : groups) {
    std::map<IpAddress, std::uint64_t> hosts;
    std::vector<detail::TimedKey> events;
    for (const Flow* flow : probes) {
      const std::uint64_t host = hosts.emplace(flow->server.address, hosts.size()).first->second;
      events.push_back({flow->first_ns, host});
    }
    const detail::Activity activity = detail::measure_distinct(std::move(events), window, options.sweep_min_hosts);
    const std::size_t distinct = activity.peak;
    if (distinct < options.sweep_min_hosts) {
      continue;
    }
    const ProbeGroup group = probes_during(probes, activity);
    Finding finding = describe_group(group);
    finding.kind = FindingKind::host_sweep;
    finding.severity = scan_severity(distinct, options.sweep_min_hosts);
    finding.title = "Host sweep";
    finding.target = std::format("port {}", key.second);
    finding.summary = std::format("{} tried port {} on {} different hosts within {:g} seconds using {} probes",
                                  finding.source, key.second, distinct, options.scan_window_seconds,
                                  style_name(main_style(group)));
    finding.evidence.insert(finding.evidence.begin(), {"distinct_hosts_in_window", static_cast<double>(distinct),
                                                       static_cast<double>(options.sweep_min_hosts), ""});
    for (const auto& [address, index] : hosts) {
      if (finding.samples.size() < max_samples) {
        finding.samples.push_back(address.to_string());
      }
    }
    findings.push_back(std::move(finding));
  }
  return findings;
}

}
