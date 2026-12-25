#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "packetloom/capture.hpp"
#include "packetloom/detectors.hpp"
#include "packetloom/flow.hpp"

namespace packetloom {

struct AnalysisOptions {
  std::size_t max_flows = 2'000'000;
  DetectorOptions detectors;
};

struct TimelineBucket {
  std::uint64_t packets = 0;
  std::uint64_t tcp_bytes = 0;
  std::uint64_t udp_bytes = 0;
  std::uint64_t other_bytes = 0;
};

struct Timeline {
  std::int64_t start_ns = 0;
  std::int64_t bucket_ns = 0;
  std::vector<TimelineBucket> buckets;
};

struct HostTotals {
  IpAddress address;
  std::uint64_t sent_packets = 0;
  std::uint64_t sent_bytes = 0;
  std::uint64_t received_packets = 0;
  std::uint64_t received_bytes = 0;
};

struct ProtocolTotals {
  std::uint64_t packets = 0;
  std::uint64_t bytes = 0;
};

struct Analysis {
  CaptureFormat format = CaptureFormat::pcap;
  std::uint64_t file_bytes = 0;
  std::uint64_t packets = 0;
  std::uint64_t wire_bytes = 0;
  std::int64_t first_ns = 0;
  std::int64_t last_ns = 0;
  std::uint64_t vlan_packets = 0;
  std::uint64_t fragments = 0;
  std::uint64_t bad_header_checksums = 0;
  std::uint64_t untracked_packets = 0;
  std::size_t omitted_findings = 0;
  std::map<std::string, ProtocolTotals> protocols;
  std::map<std::string, std::uint64_t> decode_problems;
  std::vector<CaptureIssue> issues;
  Timeline timeline;
  std::vector<HostTotals> hosts;
  std::vector<Flow> flows;
  std::vector<DnsTransaction> dns;
  std::vector<Finding> findings;
};

Analysis analyze(const Capture& capture, const AnalysisOptions& options, StreamObserver* observer = nullptr);

}
