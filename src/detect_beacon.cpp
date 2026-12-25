#include <cmath>
#include <format>
#include <map>
#include <tuple>

#include "detect_common.hpp"
#include "packetloom/detectors.hpp"

namespace packetloom {
namespace {

constexpr std::int64_t merge_gap_ns = 1'000'000'000;
constexpr double regular_tolerance = 0.25;

struct ContactGroup {
  std::vector<std::int64_t> times;
  std::vector<std::uint64_t> flow_ids;
  std::uint64_t sent_bytes = 0;
};

struct Rhythm {
  std::size_t contacts = 0;
  double interval = 0.0;
  double jitter = 0.0;
  double regular_share = 0.0;
  std::vector<double> intervals;
};

bool is_group_address(const IpAddress& address) {
  const auto& bytes = address.bytes();
  if (address.is_v6()) {
    return bytes[0] == 0xff;
  }
  return bytes[0] >= 224 || bytes[3] == 255;
}

bool is_periodic_service(Transport transport, std::uint16_t port) {
  return transport == Transport::udp && (port == 123 || port == 67 || port == 68 || port == 1900);
}

double median(std::vector<double> values) {
  const auto middle = values.begin() + static_cast<std::ptrdiff_t>(values.size() / 2);
  std::nth_element(values.begin(), middle, values.end());
  if (values.size() % 2 == 1) {
    return *middle;
  }
  return (*middle + *std::max_element(values.begin(), middle)) / 2.0;
}

Rhythm measure(std::vector<std::int64_t> times) {
  std::sort(times.begin(), times.end());
  Rhythm rhythm;
  rhythm.contacts = 1;
  std::int64_t contact_start = times.front();
  for (std::size_t i = 1; i < times.size(); ++i) {
    if (times[i] - times[i - 1] > merge_gap_ns) {
      rhythm.intervals.push_back(detail::to_seconds(times[i] - contact_start));
      contact_start = times[i];
      ++rhythm.contacts;
    }
  }
  if (rhythm.intervals.empty()) {
    return rhythm;
  }
  rhythm.interval = median(rhythm.intervals);
  std::vector<double> deviations;
  std::size_t regular = 0;
  for (const double interval : rhythm.intervals) {
    deviations.push_back(std::abs(interval - rhythm.interval));
    regular += deviations.back() <= rhythm.interval * regular_tolerance ? 1u : 0u;
  }
  rhythm.jitter = median(deviations) / rhythm.interval;
  rhythm.regular_share = detail::share(regular, rhythm.intervals.size());
  return rhythm;
}

bool is_beacon(const Rhythm& rhythm, const DetectorOptions& options) {
  return rhythm.contacts >= std::max<std::size_t>(options.beacon_min_contacts, 3) &&
         rhythm.interval >= options.beacon_min_interval_seconds && rhythm.jitter <= options.beacon_max_jitter &&
         rhythm.regular_share >= options.beacon_min_regular_share;
}

}

std::vector<Finding> detect_beacons(const std::vector<Flow>& flows, const DetectorOptions& options) {
  std::map<std::tuple<IpAddress, IpAddress, std::uint16_t, Transport>, ContactGroup> groups;
  for (const Flow& flow : flows) {
    const bool supported = flow.transport == Transport::tcp || flow.transport == Transport::udp;
    if (!supported || flow.client_activity_ns.empty() || is_group_address(flow.server.address)) {
      continue;
    }
    ContactGroup& group = groups[{flow.client.address, flow.server.address, flow.server.port, flow.transport}];
    group.times.insert(group.times.end(), flow.client_activity_ns.begin(), flow.client_activity_ns.end());
    group.flow_ids.push_back(flow.id);
    group.sent_bytes += flow.client.payload_bytes;
  }
  std::vector<Finding> findings;
  for (const auto& [key, group] : groups) {
    const auto& [client, server, port, transport] = key;
    const Rhythm rhythm = measure(group.times);
    if (!is_beacon(rhythm, options)) {
      continue;
    }
    const auto [first, last] = std::minmax_element(group.times.begin(), group.times.end());
    const bool expected = is_periodic_service(transport, port);
    Finding finding;
    finding.kind = FindingKind::beacon;
    finding.severity = expected ? Severity::low : Severity::medium;
    finding.title = expected ? "Regular contact with a periodic service" : "Beaconing";
    finding.source = client.to_string();
    finding.target = format_endpoint(server, port);
    finding.summary = std::format("{} contacted {} over {} {} times, about every {:.1f} seconds with {:.1f}% jitter",
                                  finding.source, finding.target, transport_name(transport), rhythm.contacts,
                                  rhythm.interval, rhythm.jitter * 100.0);
    finding.first_ns = *first;
    finding.last_ns = *last;
    finding.evidence = {
        {"contacts", static_cast<double>(rhythm.contacts), static_cast<double>(options.beacon_min_contacts), ""},
        {"median_interval", rhythm.interval, options.beacon_min_interval_seconds, "s"},
        {"jitter", rhythm.jitter, options.beacon_max_jitter, "ratio", LimitKind::at_most},
        {"regular_share", rhythm.regular_share, options.beacon_min_regular_share, "ratio"},
        {"mean_sent_per_contact", static_cast<double>(group.sent_bytes) / static_cast<double>(rhythm.contacts),
         std::nullopt, "bytes"},
    };
    for (std::size_t i = 0; i < std::min<std::size_t>(rhythm.intervals.size(), 12); ++i) {
      finding.samples.push_back(std::format("{:.2f} s", rhythm.intervals[i]));
    }
    detail::attach_flows(finding, group.flow_ids);
    findings.push_back(std::move(finding));
  }
  return findings;
}

}
