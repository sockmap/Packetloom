#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <utility>
#include <vector>

#include "scenarios.hpp"

namespace {

using namespace packetloom::synth;

bool save(const std::filesystem::path& path, const Bytes& bytes) {
  std::ofstream file(path, std::ios::binary | std::ios::trunc);
  file.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
  file.close();
  return static_cast<bool>(file);
}

std::vector<std::pair<std::string, Bytes>> build_captures() {
  const std::int64_t start = default_start;
  PcapOptions big_endian;
  big_endian.endian = packetloom::Endian::big;
  big_endian.nanoseconds = true;
  PcapngOptions microseconds;
  microseconds.resolution = 6;
  PcapOptions short_snap;
  short_snap.snap_length = 200;
  return {
      {"browsing.pcap", write_pcap(browsing(Random(1), start, 40))},
      {"browsing-short-snap.pcap", write_pcap(browsing(Random(1), start, 10), short_snap)},
      {"port-scan.pcap", write_pcap(port_scan(start, 1, 200), big_endian)},
      {"host-sweep.pcapng", write_pcapng(host_sweep(start, 445, 60))},
      {"syn-flood.pcapng", write_pcapng(syn_flood(Random(2), start, 1500))},
      {"dns-tunnel.pcap", write_pcap(dns_tunnel(Random(3), start, 80))},
      {"beacon.pcapng", write_pcapng(beacon(Random(4), start, 20, 30 * second, 0.05), microseconds)},
      {"overlap.pcap", write_pcap(overlapping_stream(start))},
      {"assorted.pcapng", write_pcapng(assorted_protocols(start))},
      {"incident-day.pcapng", write_pcapng(incident_day())},
  };
}

}

int main(int count, char** values) {
  if (count != 2) {
    std::cerr << "usage: packetloom-synth <output folder>\n";
    return 2;
  }
  const std::filesystem::path folder(values[1]);
  std::error_code error;
  std::filesystem::create_directories(folder, error);
  for (const auto& [name, bytes] : build_captures()) {
    if (!save(folder / name, bytes)) {
      std::cerr << "cannot write " << name << '\n';
      return 1;
    }
    std::cout << name << "  " << bytes.size() << " bytes\n";
  }
  return 0;
}
