#include "packetloom/analysis.hpp"

#include <algorithm>
#include <utility>

namespace packetloom {
namespace {

constexpr std::int64_t timeline_buckets = 120;

std::string protocol_label(const DecodedPacket& packet) {
  if (packet.problem != DecodeProblem::none) {
    return "undecoded";
  }
  if (packet.later_fragment) {
    return "fragment";
  }
  if (packet.transport != Transport::none) {
    return packet.transport == Transport::other ? "other_ip" : transport_name(packet.transport);
  }
  return packet.ether_type == 0x0806 ? "arp" : "non_ip";
}

Timeline make_timeline(std::int64_t first_ns, std::int64_t last_ns) {
  Timeline timeline;
  timeline.start_ns = first_ns;
  timeline.bucket_ns = std::max<std::int64_t>((last_ns - first_ns) / timeline_buckets + 1, 1'000'000);
  timeline.buckets.resize(static_cast<std::size_t>((last_ns - first_ns) / timeline.bucket_ns + 1));
  return timeline;
}

void add_to_timeline(Timeline& timeline, const CapturedPacket& captured, Transport transport) {
  const auto index = static_cast<std::size_t>((captured.timestamp_ns - timeline.start_ns) / timeline.bucket_ns);
  TimelineBucket& bucket = timeline.buckets[index];
  ++bucket.packets;
  if (transport == Transport::tcp) {
    bucket.tcp_bytes += captured.original_length;
  } else if (transport == Transport::udp) {
    bucket.udp_bytes += captured.original_length;
  } else {
    bucket.other_bytes += captured.original_length;
  }
}

class HostTable {
 public:
  void add(const CapturedPacket& captured, const DecodedPacket& packet) {
    HostTotals& source = entry(packet.source);
    ++source.sent_packets;
    source.sent_bytes += captured.original_length;
    HostTotals& destination = entry(packet.destination);
    ++destination.received_packets;
    destination.received_bytes += captured.original_length;
  }

  std::vector<HostTotals> by_volume() const {
    std::vector<HostTotals> hosts;
    hosts.reserve(totals_.size());
    for (const auto& [address, totals] : totals_) {
      hosts.push_back(totals);
    }
    std::stable_sort(hosts.begin(), hosts.end(), [](const HostTotals& left, const HostTotals& right) {
      return left.sent_bytes + left.received_bytes > right.sent_bytes + right.received_bytes;
    });
    return hosts;
  }

 private:
  HostTotals& entry(const IpAddress& address) {
    HostTotals& totals = totals_[address];
    totals.address = address;
    return totals;
  }

  std::map<IpAddress, HostTotals> totals_;
};

void find_time_range(const Capture& capture, Analysis& analysis) {
  if (capture.packets.empty()) {
    return;
  }
  const auto [first, last] = std::minmax_element(
      capture.packets.begin(), capture.packets.end(),
      [](const CapturedPacket& left, const CapturedPacket& right) { return left.timestamp_ns < right.timestamp_ns; });
  analysis.first_ns = first->timestamp_ns;
  analysis.last_ns = last->timestamp_ns;
  analysis.timeline = make_timeline(analysis.first_ns, analysis.last_ns);
}

void count_packet(Analysis& analysis, const CapturedPacket& captured, const DecodedPacket& packet) {
  ++analysis.packets;
  analysis.wire_bytes += captured.original_length;
  ProtocolTotals& protocol = analysis.protocols[protocol_label(packet)];
  ++protocol.packets;
  protocol.bytes += captured.original_length;
  analysis.vlan_packets += packet.vlan_count > 0 ? 1u : 0u;
  analysis.fragments += packet.fragment ? 1u : 0u;
  analysis.bad_header_checksums += packet.header_checksum_valid ? 0u : 1u;
  if (packet.problem != DecodeProblem::none) {
    ++analysis.decode_problems[problem_name(packet.problem)];
  }
  add_to_timeline(analysis.timeline, captured, packet.transport);
}

}

Analysis analyze(const Capture& capture, const AnalysisOptions& options, StreamObserver* observer) {
  Analysis analysis;
  analysis.format = capture.format;
  analysis.file_bytes = capture.storage.size();
  analysis.issues = capture.issues;
  find_time_range(capture, analysis);
  FlowTracker tracker(options.max_flows, observer);
  HostTable hosts;
  for (const CapturedPacket& captured : capture.packets) {
    const DecodedPacket packet = decode_packet(captured.link_type, captured.data);
    count_packet(analysis, captured, packet);
    if (packet.has_ip) {
      hosts.add(captured, packet);
    }
    tracker.add(captured, packet);
  }
  tracker.finish();
  DetectionResult detection = run_detectors(tracker, options.detectors);
  analysis.untracked_packets = tracker.untracked_packets();
  analysis.omitted_findings = detection.omitted;
  analysis.findings = std::move(detection.findings);
  analysis.hosts = hosts.by_volume();
  analysis.flows = std::move(tracker.flows);
  analysis.dns = std::move(tracker.dns);
  return analysis;
}

}
