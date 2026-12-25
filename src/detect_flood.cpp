#include <format>
#include <map>
#include <set>

#include "detect_common.hpp"
#include "packetloom/detectors.hpp"

namespace packetloom {
namespace {

struct FloodTotals {
  std::vector<std::uint64_t> flow_ids;
  std::set<IpAddress> sources;
  std::size_t syns = 0;
  std::size_t completed = 0;
  std::size_t answered = 0;
};

using Targets = std::map<std::pair<IpAddress, std::uint16_t>, std::vector<SynEvent>>;

Targets group_targets(const std::vector<Flow>& flows, const std::vector<SynEvent>& events) {
  Targets targets;
  for (const SynEvent& event : events) {
    const FlowSide& server = flows[event.flow_id].server;
    targets[{server.address, server.port}].push_back(event);
  }
  for (auto& [key, target] : targets) {
    std::stable_sort(target.begin(), target.end(),
                     [](const SynEvent& left, const SynEvent& right) { return left.time_ns < right.time_ns; });
  }
  return targets;
}

detail::Activity measure_syns(const std::vector<SynEvent>& events, std::int64_t window_ns, std::size_t minimum) {
  detail::Activity activity;
  std::size_t oldest = 0;
  for (std::size_t i = 0; i < events.size(); ++i) {
    while (events[i].time_ns - events[oldest].time_ns > window_ns) {
      ++oldest;
    }
    activity.note(i - oldest + 1, minimum, events[oldest].time_ns, events[i].time_ns);
  }
  return activity;
}

FloodTotals total_during(const std::vector<Flow>& flows, const std::vector<SynEvent>& events,
                         const detail::Activity& activity) {
  FloodTotals totals;
  std::set<std::uint64_t> counted;
  for (const SynEvent& event : events) {
    if (!activity.contains(event.time_ns)) {
      continue;
    }
    ++totals.syns;
    if (!counted.insert(event.flow_id).second) {
      continue;
    }
    const Flow& flow = flows[event.flow_id];
    totals.flow_ids.push_back(flow.id);
    totals.sources.insert(flow.client.address);
    totals.completed += flow.handshake_seen ? 1u : 0u;
    totals.answered += (flow.server.flags_seen & tcp_flag::syn) != 0 ? 1u : 0u;
  }
  return totals;
}

}

std::vector<Finding> detect_syn_floods(const std::vector<Flow>& flows, const std::vector<SynEvent>& events,
                                       const DetectorOptions& options) {
  std::vector<Finding> findings;
  const std::int64_t window = detail::to_nanoseconds(options.flood_window_seconds);
  for (const auto& [key, target_events] : group_targets(flows, events)) {
    const detail::Activity activity = measure_syns(target_events, window, options.flood_min_syns);
    if (activity.peak < options.flood_min_syns) {
      continue;
    }
    const FloodTotals target = total_during(flows, target_events, activity);
    const double completed = detail::share(target.completed, target.flow_ids.size());
    if (completed > options.flood_max_completed_share) {
      continue;
    }
    Finding finding;
    finding.kind = FindingKind::syn_flood;
    finding.severity = activity.peak >= options.flood_min_syns * 10 ? Severity::critical : Severity::high;
    finding.title = "SYN flood";
    finding.source = target.sources.size() == 1 ? target.sources.begin()->to_string()
                                                : std::format("{} sources", target.sources.size());
    finding.target = format_endpoint(key.first, key.second);
    finding.summary =
        std::format("{} received {} SYN packets within {:g} seconds and {:.1f}% of attempts finished a handshake",
                    finding.target, activity.peak, options.flood_window_seconds, completed * 100.0);
    finding.first_ns = activity.first_ns;
    finding.last_ns = activity.last_ns;
    finding.evidence = {
        {"syns_in_window", static_cast<double>(activity.peak), static_cast<double>(options.flood_min_syns), ""},
        {"completed_share", completed, options.flood_max_completed_share, "ratio", LimitKind::at_most},
        {"distinct_sources", static_cast<double>(target.sources.size()), std::nullopt, ""},
        {"syns_total", static_cast<double>(target.syns), std::nullopt, ""},
        {"answered_attempts", static_cast<double>(target.answered), std::nullopt, ""},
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
