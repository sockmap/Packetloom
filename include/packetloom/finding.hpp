#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace packetloom {

enum class Severity : std::uint8_t { low, medium, high, critical };

enum class FindingKind : std::uint8_t { port_scan, host_sweep, syn_flood, dns_tunnel, beacon, stream_conflict };

enum class LimitKind : std::uint8_t { at_least, at_most };

struct Evidence {
  std::string name;
  double value = 0.0;
  std::optional<double> threshold;
  std::string unit;
  LimitKind limit = LimitKind::at_least;
};

struct Finding {
  std::string id;
  FindingKind kind = FindingKind::port_scan;
  Severity severity = Severity::low;
  std::string title;
  std::string summary;
  std::string source;
  std::string target;
  std::int64_t first_ns = 0;
  std::int64_t last_ns = 0;
  std::vector<Evidence> evidence;
  std::vector<std::string> samples;
  std::uint64_t flow_count = 0;
  std::vector<std::uint64_t> flow_ids;
};

const char* severity_name(Severity severity) noexcept;
const char* finding_kind_name(FindingKind kind) noexcept;

}
