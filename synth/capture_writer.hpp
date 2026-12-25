#pragma once

#include <cstdint>
#include <vector>

#include "packets.hpp"

namespace packetloom::synth {

struct TimedPacket {
  std::int64_t time_ns = 0;
  Bytes data;
};

using Packets = std::vector<TimedPacket>;

struct PcapOptions {
  Endian endian = Endian::little;
  bool nanoseconds = false;
  std::uint32_t link_type = 1;
  std::uint32_t snap_length = 262144;
};

struct PcapngOptions {
  Endian endian = Endian::little;
  std::uint8_t resolution = 9;
  std::uint32_t link_type = 1;
  std::int64_t offset_seconds = 0;
  bool include_unknown_block = false;
};

void sort_by_time(Packets& packets);
Bytes write_pcap(const Packets& packets, const PcapOptions& options = {});
Bytes write_pcapng(const Packets& packets, const PcapngOptions& options = {});
Bytes pcapng_block(std::uint32_t type, const Bytes& body, Endian endian = Endian::little);
Bytes pcapng_section(Endian endian = Endian::little);

}
