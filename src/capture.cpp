#include "packetloom/capture.hpp"

#include <algorithm>
#include <fstream>
#include <limits>
#include <optional>

namespace packetloom {
namespace {

constexpr std::int64_t nanoseconds_per_second = 1'000'000'000;
constexpr std::uint32_t max_packet_length = 64u * 1024 * 1024;

constexpr std::uint32_t pcap_magic_micro = 0xa1b2c3d4;
constexpr std::uint32_t pcap_magic_nano = 0xa1b23c4d;
constexpr std::uint32_t pcapng_section_block = 0x0a0d0d0a;
constexpr std::uint32_t pcapng_byte_order_magic = 0x1a2b3c4d;
constexpr std::uint32_t pcapng_interface_block = 1;
constexpr std::uint32_t pcapng_legacy_packet_block = 2;
constexpr std::uint32_t pcapng_simple_packet_block = 3;
constexpr std::uint32_t pcapng_enhanced_packet_block = 6;
constexpr std::uint16_t option_end = 0;
constexpr std::uint16_t option_timestamp_resolution = 9;
constexpr std::uint16_t option_timestamp_offset = 14;

std::optional<std::int64_t> combine_time(std::uint64_t seconds, std::uint64_t nanoseconds,
                                         std::int64_t offset_seconds) {
  constexpr std::int64_t limit = std::numeric_limits<std::int64_t>::max() / nanoseconds_per_second - 1;
  if (seconds > static_cast<std::uint64_t>(limit) || offset_seconds > limit || offset_seconds < -limit) {
    return std::nullopt;
  }
  const std::int64_t total = static_cast<std::int64_t>(seconds) + offset_seconds;
  if (total > limit || total < 0) {
    return std::nullopt;
  }
  return total * nanoseconds_per_second + static_cast<std::int64_t>(nanoseconds);
}

class PcapParser {
 public:
  explicit PcapParser(Capture& capture) : capture_(capture), reader_(capture.storage) {}

  void run() {
    read_header();
    while (reader_.remaining() > 0 && read_record()) {
    }
  }

 private:
  void read_header() {
    ByteReader probe(capture_.storage, Endian::little);
    const std::uint32_t magic = probe.u32();
    const bool little = magic == pcap_magic_micro || magic == pcap_magic_nano;
    reader_.set_endian(little ? Endian::little : Endian::big);
    nanosecond_ = reader_.u32() == pcap_magic_nano;
    const std::uint16_t major = reader_.u16();
    reader_.skip(2 + 4 + 4 + 4);
    link_type_ = reader_.u32() & 0xffff;
    if (!reader_.ok()) {
      throw CaptureError("pcap file header is truncated");
    }
    if (major != 2) {
      throw CaptureError("unsupported pcap version " + std::to_string(major));
    }
  }

  bool read_record() {
    const std::uint64_t offset = reader_.position();
    const std::uint32_t seconds = reader_.u32();
    const std::uint32_t fraction = reader_.u32();
    const std::uint32_t captured_length = reader_.u32();
    const std::uint32_t original_length = reader_.u32();
    if (!reader_.ok()) {
      return stop(offset, "packet record header is truncated");
    }
    if (captured_length > max_packet_length) {
      return stop(offset, "packet record length is implausible, the file is corrupted here");
    }
    const ByteView data = reader_.bytes(captured_length);
    if (!reader_.ok()) {
      return stop(offset, "packet data is truncated");
    }
    CapturedPacket packet;
    packet.number = capture_.packets.size() + 1;
    packet.timestamp_ns = record_time(seconds, fraction, offset);
    packet.original_length = std::max(original_length, captured_length);
    packet.link_type = link_type_;
    packet.data = data;
    capture_.packets.push_back(packet);
    return true;
  }

  std::int64_t record_time(std::uint32_t seconds, std::uint32_t fraction, std::uint64_t offset) {
    const std::uint64_t nanoseconds = nanosecond_ ? fraction : std::uint64_t{fraction} * 1000;
    if (nanoseconds >= static_cast<std::uint64_t>(nanoseconds_per_second) && !reported_fraction_) {
      reported_fraction_ = true;
      capture_.issues.push_back({offset, "packet timestamp has a fraction above one second"});
    }
    return std::int64_t{seconds} * nanoseconds_per_second + static_cast<std::int64_t>(nanoseconds);
  }

  bool stop(std::uint64_t offset, const char* message) {
    capture_.issues.push_back({offset, message});
    return false;
  }

  Capture& capture_;
  ByteReader reader_;
  bool nanosecond_ = false;
  bool reported_fraction_ = false;
  std::uint32_t link_type_ = 0;
};

struct CaptureInterface {
  std::uint32_t link_type = 0;
  std::uint32_t snap_length = 0;
  std::uint8_t resolution = 6;
  std::int64_t offset_seconds = 0;
};

std::optional<std::int64_t> scale_timestamp(std::uint64_t ticks, const CaptureInterface& interface) {
  const bool binary = (interface.resolution & 0x80) != 0;
  const unsigned exponent = interface.resolution & 0x7f;
  if (binary) {
    if (exponent > 63) {
      return std::nullopt;
    }
    const std::uint64_t seconds = ticks >> exponent;
    std::uint64_t fraction = ticks & ((std::uint64_t{1} << exponent) - 1);
    unsigned shift = exponent;
    if (shift > 34) {
      fraction >>= shift - 34;
      shift = 34;
    }
    const std::uint64_t nanoseconds = (fraction * static_cast<std::uint64_t>(nanoseconds_per_second)) >> shift;
    return combine_time(seconds, nanoseconds, interface.offset_seconds);
  }
  if (exponent > 19) {
    return std::nullopt;
  }
  std::uint64_t units = 1;
  for (unsigned i = 0; i < exponent; ++i) {
    units *= 10;
  }
  const std::uint64_t fraction = ticks % units;
  const auto billion = static_cast<std::uint64_t>(nanoseconds_per_second);
  const std::uint64_t nanoseconds = units <= billion ? fraction * (billion / units) : fraction / (units / billion);
  return combine_time(ticks / units, nanoseconds, interface.offset_seconds);
}

class PcapngParser {
 public:
  explicit PcapngParser(Capture& capture) : capture_(capture), reader_(capture.storage) {}

  void run() {
    while (reader_.remaining() > 0 && read_block()) {
    }
  }

 private:
  bool read_block() {
    const std::uint64_t offset = reader_.position();
    const std::uint32_t type = reader_.u32();
    if (type == pcapng_section_block && !read_section_endian()) {
      return stop(offset, "section header has an unknown byte order mark");
    }
    const std::uint32_t total_length = reader_.u32();
    if (!reader_.ok()) {
      return stop(offset, "block header is truncated");
    }
    if (total_length < 12 || total_length % 4 != 0) {
      return stop(offset, "block length is invalid, the file is corrupted here");
    }
    const ByteView body = reader_.bytes(total_length - 12);
    const std::uint32_t trailing_length = reader_.u32();
    if (!reader_.ok()) {
      return stop(offset, "block is truncated");
    }
    if (trailing_length != total_length) {
      return stop(offset, "block lengths disagree, the file is corrupted here");
    }
    return handle_block(type, body, offset);
  }

  bool read_section_endian() {
    ByteReader probe(reader_.rest(), Endian::little);
    probe.skip(4);
    const std::uint32_t mark = probe.u32();
    if (!probe.ok()) {
      return true;
    }
    if (mark == pcapng_byte_order_magic) {
      endian_ = Endian::little;
    } else if (mark == 0x4d3c2b1a) {
      endian_ = Endian::big;
    } else {
      return false;
    }
    reader_.set_endian(endian_);
    return true;
  }

  bool handle_block(std::uint32_t type, ByteView body, std::uint64_t offset) {
    ByteReader block(body, endian_);
    switch (type) {
      case pcapng_section_block:
        return read_section(block, offset);
      case pcapng_interface_block:
        read_interface(block, offset);
        return true;
      case pcapng_enhanced_packet_block:
        read_enhanced_packet(block, offset, false);
        return true;
      case pcapng_legacy_packet_block:
        read_enhanced_packet(block, offset, true);
        return true;
      case pcapng_simple_packet_block:
        read_simple_packet(block, offset);
        return true;
      default:
        return true;
    }
  }

  bool read_section(ByteReader& block, std::uint64_t offset) {
    block.skip(4);
    const std::uint16_t major = block.u16();
    if (!block.ok()) {
      return stop(offset, "section header is truncated");
    }
    if (major != 1) {
      return stop(offset, "section uses an unsupported pcapng version");
    }
    interfaces_.clear();
    return true;
  }

  void read_interface(ByteReader& block, std::uint64_t offset) {
    CaptureInterface interface;
    interface.link_type = block.u16();
    block.skip(2);
    interface.snap_length = block.u32();
    if (!block.ok()) {
      report(offset, "interface description is truncated");
    }
    while (block.ok() && block.remaining() >= 4) {
      const std::uint16_t code = block.u16();
      const std::uint16_t length = block.u16();
      if (code == option_end) {
        break;
      }
      ByteReader value(block.bytes(length), endian_);
      if (code == option_timestamp_resolution && length == 1) {
        interface.resolution = value.u8();
      } else if (code == option_timestamp_offset && length == 8) {
        interface.offset_seconds = static_cast<std::int64_t>(value.u64());
      }
      block.skip(std::min<std::size_t>((4 - length % 4) % 4, block.remaining()));
    }
    interfaces_.push_back(interface);
  }

  void read_enhanced_packet(ByteReader& block, std::uint64_t offset, bool legacy) {
    std::uint32_t interface_id = 0;
    if (legacy) {
      interface_id = block.u16();
      block.skip(2);
    } else {
      interface_id = block.u32();
    }
    const std::uint64_t high = block.u32();
    const std::uint64_t low = block.u32();
    const std::uint32_t captured_length = block.u32();
    const std::uint32_t original_length = block.u32();
    const ByteView data = block.bytes(captured_length);
    if (!block.ok()) {
      report(offset, "packet block is malformed and was skipped");
      return;
    }
    if (interface_id >= interfaces_.size()) {
      report(offset, "packet refers to an interface that was never described");
      return;
    }
    const CaptureInterface& interface = interfaces_[interface_id];
    const std::optional<std::int64_t> time = scale_timestamp((high << 32) | low, interface);
    if (!time) {
      report(offset, "packet timestamp is out of range, the previous one was used");
    }
    append(interface.link_type, time.value_or(last_time_), original_length, data);
  }

  void read_simple_packet(ByteReader& block, std::uint64_t offset) {
    const std::uint32_t original_length = block.u32();
    if (!block.ok()) {
      report(offset, "simple packet block is truncated");
      return;
    }
    if (interfaces_.empty()) {
      report(offset, "packet refers to an interface that was never described");
      return;
    }
    const CaptureInterface& interface = interfaces_.front();
    std::size_t length = std::min<std::size_t>(original_length, block.remaining());
    if (interface.snap_length != 0) {
      length = std::min<std::size_t>(length, interface.snap_length);
    }
    if (!reported_untimed_) {
      reported_untimed_ = true;
      report(offset, "simple packet blocks carry no timestamp, the previous one was used");
    }
    append(interface.link_type, last_time_, original_length, block.bytes(length));
  }

  void append(std::uint32_t link_type, std::int64_t time, std::uint32_t original_length, ByteView data) {
    CapturedPacket packet;
    packet.number = capture_.packets.size() + 1;
    packet.timestamp_ns = time;
    packet.original_length = std::max(original_length, static_cast<std::uint32_t>(data.size()));
    packet.link_type = link_type;
    packet.data = data;
    capture_.packets.push_back(packet);
    last_time_ = time;
  }

  void report(std::uint64_t offset, const char* message) {
    constexpr std::size_t max_issues = 1000;
    if (capture_.issues.size() < max_issues) {
      capture_.issues.push_back({offset, message});
    }
  }

  bool stop(std::uint64_t offset, const char* message) {
    capture_.issues.push_back({offset, message});
    return false;
  }

  Capture& capture_;
  ByteReader reader_;
  Endian endian_ = Endian::little;
  std::vector<CaptureInterface> interfaces_;
  std::int64_t last_time_ = 0;
  bool reported_untimed_ = false;
};

bool is_pcap_magic(std::uint32_t magic) {
  return magic == pcap_magic_micro || magic == pcap_magic_nano;
}

}

Capture parse_capture(std::vector<std::uint8_t> bytes) {
  Capture capture;
  capture.storage = std::move(bytes);
  const std::uint32_t big = ByteReader(capture.storage, Endian::big).u32();
  const std::uint32_t little = ByteReader(capture.storage, Endian::little).u32();
  if (is_pcap_magic(big) || is_pcap_magic(little)) {
    capture.format = CaptureFormat::pcap;
    PcapParser(capture).run();
  } else if (big == pcapng_section_block) {
    capture.format = CaptureFormat::pcapng;
    PcapngParser(capture).run();
  } else {
    throw CaptureError("not a pcap or pcapng file");
  }
  return capture;
}

Capture load_capture(const std::filesystem::path& path) {
  std::error_code error;
  const std::uintmax_t size = std::filesystem::file_size(path, error);
  std::ifstream file(path, std::ios::binary);
  if (error || !file) {
    throw CaptureError("cannot open the capture file");
  }
  std::vector<std::uint8_t> bytes(static_cast<std::size_t>(size));
  file.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
  if (static_cast<std::uintmax_t>(file.gcount()) != size) {
    throw CaptureError("cannot read the whole capture file");
  }
  return parse_capture(std::move(bytes));
}

const char* format_name(CaptureFormat format) noexcept {
  return format == CaptureFormat::pcap ? "pcap" : "pcapng";
}

}
