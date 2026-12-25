#pragma once

#include <cstddef>
#include <string>

#include "packetloom/analysis.hpp"

namespace packetloom {

struct ReportOptions {
  std::string file_name;
  bool pretty = false;
  std::size_t max_flows = 5000;
  std::size_t max_dns = 5000;
  std::size_t max_hosts = 100;
};

std::string analysis_to_json(const Analysis& analysis, const ReportOptions& options);
std::string analysis_to_text(const Analysis& analysis, const ReportOptions& options);
std::string packet_to_json(const CapturedPacket& captured, const DecodedPacket& packet);
std::string format_time(std::int64_t time_ns);

}
