#include <format>
#include <map>
#include <set>

#include "detect_common.hpp"
#include "packetloom/detectors.hpp"

namespace packetloom {
namespace {

struct FloodTarget {
  std::vector<std::int64_t> times;
  std::vector<std::uint64_t> flow_ids;
  std::set<IpAddress> sources;
  std::size_t completed = 0;
  std::size_t answered = 0;
};

struct Peak {
  std::size_t count = 0;
  std::int64_t start_ns = 0;
};

Peak busiest_window(const std::vector<std::int64_t>& times, std::int64_t window_ns) {
  Peak peak;
  std::size_t oldest = 0;
  for (std::size_t i = 0; i < times.size(); ++i) {
    while (times[i] - times[oldest] > window_ns) {
      ++oldest;
    }
    if (i - oldest + 1 > peak.count) {
      peak = {i - oldest + 1, times[oldest]};
    }
  }
  return peak;
}

std::map<std::pair<IpAddress, std::uint16_t>, FloodTarget> group_targets(const std::vector<Flow>& flows,
                                                                         const std::vector<SynEvent>& events) {
  std::map<std::pair<IpAddress, std::uint16_t>, FloodTarget> targets;
  std::vector<bool> counted(flows.size(), false);
  for (const SynEvent& event : events) {
    const Flow& flow = flows[event.flow_id];
    FloodTarget& target = targets[{flow.server.address, flow.server.port}];
    target.times.push_back(event.time_ns);
    if (counted[flow.id]) {
      continue;
    }
    counted[flow.id] = true;
    target.flow_ids.push_back(flow.id);
    target.sources.insert(flow.client.address);
    target.completed += flow.handshake_seen ? 1u : 0u;
    target.answered += (flow.server.flags_seen & tcp_flag::syn) != 0 ? 1u : 0u;
  }
  return targets;
}

}

std::vector<Finding> detect_syn_floods(const std::vector<Flow>& flows, const std::vector<SynEvent>& events,
                                       const DetectorOptions& options) {
  std::vector<Finding> findings;
  const std::int64_t window = detail::to_nanoseconds(options.flood_window_seconds);
  auto targets = group_targets(flows, events);
  for (auto& [key, target] : targets) {
    std::sort(target.times.begin(), target.times.end());
    const Peak peak = busiest_window(target.times, window);
    const double completed = detail::share(target.completed, target.flow_ids.size());
    if (peak.count < options.flood_min_syns || completed > options.flood_max_completed_share) {
      continue;
    }
    Finding finding;
    finding.kind = FindingKind::syn_flood;
    finding.severity = peak.count >= options.flood_min_syns * 10 ? Severity::critical : Severity::high;
    finding.title = "SYN flood";
    finding.source = target.sources.size() == 1 ? target.sources.begin()->to_string()
                                                : std::format("{} sources", target.sources.size());
    finding.target = format_endpoint(key.first, key.second);
    finding.summary =
        std::format("{} received {} SYN packets within {:g} seconds and {:.1f}% of attempts finished a handshake",
                    finding.target, peak.count, options.flood_window_seconds, completed * 100.0);
    finding.first_ns = target.times.front();
    finding.last_ns = target.times.back();
    finding.evidence = {
        {"syns_in_window", static_cast<double>(peak.count), static_cast<double>(options.flood_min_syns), ""},
        {"completed_share", completed, options.flood_max_completed_share, "ratio", LimitKind::at_most},
        {"distinct_sources", static_cast<double>(target.sources.size()), std::nullopt, ""},
        {"syns_total", static_cast<double>(target.times.size()), std::nullopt, ""},
        {"answered_attempts", static_cast<double>(target.answered), std::nullopt, ""},
        {"peak_offset", detail::to_seconds(peak.start_ns - finding.first_ns), std::nullopt, "s"},
    };
    for (const IpAddress& source : target.sources) {
      if (finding.samples.size() == 10) {
        break;
      }
      finding.samples.push_back(source.to_string());
    }
    detail::attach_flows(finding, target.flow_ids);
    findings.push_back(std::move(finding));
  }
  return findings;
}

}
