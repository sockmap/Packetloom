#include "packetloom/detectors.hpp"

#include <algorithm>
#include <format>
#include <iterator>

#include "detect_common.hpp"

namespace packetloom {
namespace {

constexpr std::size_t max_findings_per_kind = 200;

void append(DetectionResult& result, std::vector<Finding> found) {
  std::stable_sort(found.begin(), found.end(),
                   [](const Finding& left, const Finding& right) { return left.severity > right.severity; });
  if (found.size() > max_findings_per_kind) {
    result.omitted += found.size() - max_findings_per_kind;
    found.resize(max_findings_per_kind);
  }
  for (std::size_t i = 0; i < found.size(); ++i) {
    found[i].id = std::format("{}-{}", finding_kind_name(found[i].kind), i + 1);
  }
  std::move(found.begin(), found.end(), std::back_inserter(result.findings));
}

}

std::vector<Finding> detect_stream_conflicts(const std::vector<Flow>& flows) {
  std::vector<Finding> findings;
  for (const Flow& flow : flows) {
    const std::uint64_t conflicting = flow.client.stream.conflicting_bytes + flow.server.stream.conflicting_bytes;
    if (conflicting == 0) {
      continue;
    }
    Finding finding;
    finding.kind = FindingKind::stream_conflict;
    finding.severity = Severity::medium;
    finding.title = "Conflicting TCP overlap";
    finding.source = format_endpoint(flow.client.address, flow.client.port);
    finding.target = format_endpoint(flow.server.address, flow.server.port);
    finding.summary = std::format(
        "Flow {} carried {} bytes that differ from data already sent at the same stream position", flow.id,
        conflicting);
    finding.first_ns = flow.first_ns;
    finding.last_ns = flow.last_ns;
    finding.evidence = {
        {"client_conflicting_bytes", static_cast<double>(flow.client.stream.conflicting_bytes), std::nullopt, "bytes"},
        {"server_conflicting_bytes", static_cast<double>(flow.server.stream.conflicting_bytes), std::nullopt, "bytes"},
    };
    detail::attach_flows(finding, {flow.id});
    findings.push_back(std::move(finding));
  }
  return findings;
}

DetectionResult run_detectors(const FlowTracker& tracker, const DetectorOptions& options) {
  DetectionResult result;
  append(result, detect_port_scans(tracker.flows, options));
  append(result, detect_host_sweeps(tracker.flows, options));
  append(result, detect_syn_floods(tracker.flows, tracker.syn_events, options));
  append(result, detect_dns_tunnels(tracker.dns, options));
  append(result, detect_beacons(tracker.flows, options));
  append(result, detect_stream_conflicts(tracker.flows));
  std::stable_sort(result.findings.begin(), result.findings.end(),
                   [](const Finding& left, const Finding& right) { return left.severity > right.severity; });
  return result;
}

const char* severity_name(Severity severity) noexcept {
  switch (severity) {
    case Severity::critical:
      return "critical";
    case Severity::high:
      return "high";
    case Severity::medium:
      return "medium";
    default:
      return "low";
  }
}

const char* finding_kind_name(FindingKind kind) noexcept {
  switch (kind) {
    case FindingKind::port_scan:
      return "port_scan";
    case FindingKind::host_sweep:
      return "host_sweep";
    case FindingKind::syn_flood:
      return "syn_flood";
    case FindingKind::dns_tunnel:
      return "dns_tunnel";
    case FindingKind::beacon:
      return "beacon";
    default:
      return "stream_conflict";
  }
}

}
