#pragma once

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

#include "packetloom/finding.hpp"
#include "packetloom/flow.hpp"

namespace packetloom {

struct DetectorOptions {
  double scan_window_seconds = 60.0;
  std::size_t scan_min_ports = 20;
  std::size_t sweep_min_hosts = 20;

  double flood_window_seconds = 10.0;
  std::size_t flood_min_syns = 200;
  double flood_max_completed_share = 0.2;

  std::size_t tunnel_min_names = 25;
  double tunnel_min_length = 25.0;
  double tunnel_min_entropy = 3.5;
  double tunnel_min_record_share = 0.3;

  std::size_t beacon_min_contacts = 8;
  double beacon_min_interval_seconds = 5.0;
  double beacon_max_jitter = 0.15;
  double beacon_min_regular_share = 0.8;
};

struct DetectionResult {
  std::vector<Finding> findings;
  std::size_t omitted = 0;
};

std::vector<Finding> detect_port_scans(const std::vector<Flow>& flows, const DetectorOptions& options);
std::vector<Finding> detect_host_sweeps(const std::vector<Flow>& flows, const DetectorOptions& options);
std::vector<Finding> detect_syn_floods(const std::vector<Flow>& flows, const std::vector<SynEvent>& events,
                                       const DetectorOptions& options);
std::vector<Finding> detect_dns_tunnels(const std::vector<DnsTransaction>& dns, const DetectorOptions& options);
std::vector<Finding> detect_beacons(const std::vector<Flow>& flows, const DetectorOptions& options);
std::vector<Finding> detect_stream_conflicts(const std::vector<Flow>& flows);

DetectionResult run_detectors(const FlowTracker& tracker, const DetectorOptions& options);

std::string registered_domain(std::string_view name);

}
