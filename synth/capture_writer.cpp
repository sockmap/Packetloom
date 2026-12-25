#include "capture_writer.hpp"

#include <algorithm>

namespace packetloom::synth {
namespace {

std::uint64_t to_ticks(std::int64_t time_ns, const PcapngOptions& options) {
  const std::int64_t shifted = time_ns - options.offset_seconds * 1'000'000'000;
  const auto seconds = static_cast<std::uint64_t>(shifted / 1'000'000'000);
  const auto fraction = static_cast<std::uint64_t>(shifted % 1'000'000'000);
  if ((options.resolution & 0x80) != 0) {
    const unsigned exponent = options.resolution & 0x7f;
    return (seconds << exponent) + (fraction << exponent) / 1'000'000'000;
  }
  std::uint64_t units = 1;
  for (std::uint8_t i = 0; i < options.resolution; ++i) {
    units *= 10;
  }
  return units <= 1'000'000'000 ? seconds * units + fraction / (1'000'000'000 / units)
                                : seconds * units + fraction * (units / 1'000'000'000);
}

}

void sort_by_time(Packets& packets) {
  std::stable_sort(packets.begin(), packets.end(),
                   [](const TimedPacket& left, const TimedPacket& right) { return left.time_ns < right.time_ns; });
}

Bytes write_pcap(const Packets& packets, const PcapOptions& options) {
  ByteWriter writer(options.endian);
  writer.u32(options.nanoseconds ? 0xa1b23c4d : 0xa1b2c3d4).u16(2).u16(4).u32(0).u32(0);
  writer.u32(options.snap_length).u32(options.link_type);
  for (const TimedPacket& packet : packets) {
    const auto fraction = static_cast<std::uint64_t>(packet.time_ns % 1'000'000'000);
    const std::size_t captured = std::min<std::size_t>(packet.data.size(), options.snap_length);
    writer.u32(static_cast<std::uint64_t>(packet.time_ns / 1'000'000'000));
    writer.u32(options.nanoseconds ? fraction : fraction / 1000).u32(captured).u32(packet.data.size());
    writer.append(ByteView(packet.data).first(captured));
  }
  return writer.bytes;
}

Bytes pcapng_block(std::uint32_t type, const Bytes& body, Endian endian) {
  ByteWriter writer(endian);
  const std::size_t padded = (body.size() + 3) / 4 * 4;
  writer.u32(type).u32(padded + 12).append(body).zeros(padded - body.size()).u32(padded + 12);
  return writer.bytes;
}

Bytes pcapng_section(Endian endian) {
  ByteWriter body(endian);
  body.u32(0x1a2b3c4d).u16(1).u16(0).u64(0xffffffffffffffffULL);
  return pcapng_block(0x0a0d0d0a, body.bytes, endian);
}

Bytes write_pcapng(const Packets& packets, const PcapngOptions& options) {
  ByteWriter file(options.endian);
  file.append(pcapng_section(options.endian));
  ByteWriter interface_body(options.endian);
  interface_body.u16(options.link_type).u16(0).u32(0);
  interface_body.u16(9).u16(1).u8(options.resolution).zeros(3);
  interface_body.u16(14).u16(8).u64(static_cast<std::uint64_t>(options.offset_seconds));
  interface_body.u16(0).u16(0);
  file.append(pcapng_block(1, interface_body.bytes, options.endian));
  if (options.include_unknown_block) {
    file.append(pcapng_block(0x0bad, Bytes{1, 2, 3, 4, 5}, options.endian));
  }
  for (const TimedPacket& packet : packets) {
    const std::uint64_t ticks = to_ticks(packet.time_ns, options);
    ByteWriter body(options.endian);
    body.u32(0).u32(ticks >> 32).u32(ticks & 0xffffffff).u32(packet.data.size()).u32(packet.data.size());
    body.append(packet.data);
    file.append(pcapng_block(6, body.bytes, options.endian));
  }
  return file.bytes;
}

}
