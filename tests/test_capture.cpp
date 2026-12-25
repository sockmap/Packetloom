#include "harness.hpp"
#include "packetloom/capture.hpp"
#include "scenarios.hpp"

using namespace packetloom;
using namespace packetloom::synth;

namespace {

Packets small_packets() {
  return {{default_start + 123'456'789, Bytes(61, 1)}, {default_start + second, Bytes(62, 2)}, {default_start + 2 * second, Bytes(1, 3)}};
}

void check_matches(const Capture& capture, const Packets& expected, std::int64_t precision_ns) {
  CHECK_EQUAL(capture.packets.size(), expected.size());
  CHECK_EQUAL(capture.issues.size(), std::size_t{0});
  for (std::size_t i = 0; i < expected.size(); ++i) {
    CHECK_EQUAL(capture.packets[i].number, i + 1);
    CHECK_EQUAL(capture.packets[i].timestamp_ns, expected[i].time_ns / precision_ns * precision_ns);
    CHECK(std::equal(expected[i].data.begin(), expected[i].data.end(), capture.packets[i].data.begin(), capture.packets[i].data.end()));
  }
}

bool rejects(const Bytes& bytes) {
  try {
    parse_capture(bytes);
  } catch (const CaptureError&) {
    return true;
  }
  return false;
}

}

TEST("capture/pcap in both byte orders and precisions") {
  for (const Endian endian : {Endian::little, Endian::big}) {
    for (const bool nanoseconds : {false, true}) {
      PcapOptions options;
      options.endian = endian;
      options.nanoseconds = nanoseconds;
      const Capture capture = parse_capture(write_pcap(small_packets(), options));
      CHECK(capture.format == CaptureFormat::pcap);
      check_matches(capture, small_packets(), nanoseconds ? 1 : 1000);
    }
  }
}

TEST("capture/pcapng in both byte orders and several resolutions") {
  for (const Endian endian : {Endian::little, Endian::big}) {
    for (const auto& [resolution, precision] : {std::pair{3, 1'000'000}, std::pair{6, 1000}, std::pair{9, 1}}) {
      PcapngOptions options;
      options.endian = endian;
      options.resolution = static_cast<std::uint8_t>(resolution);
      options.include_unknown_block = true;
      const Capture capture = parse_capture(write_pcapng(small_packets(), options));
      CHECK(capture.format == CaptureFormat::pcapng);
      check_matches(capture, small_packets(), precision);
    }
  }
}

TEST("capture/pcapng binary resolution and time offset") {
  PcapngOptions options;
  options.resolution = 0x80 | 30;
  options.offset_seconds = 1000;
  const Capture capture = parse_capture(write_pcapng(small_packets(), options));
  CHECK_EQUAL(capture.packets.size(), std::size_t{3});
  CHECK_EQUAL(capture.packets[1].timestamp_ns, default_start + second);
  CHECK(std::abs(capture.packets[0].timestamp_ns - (default_start + 123'456'789)) <= 1);
}

TEST("capture/pcapng impossible resolution keeps the packet") {
  PcapngOptions options;
  options.resolution = 6;
  Bytes bytes = write_pcapng(small_packets(), options);
  const Bytes marker{9, 0, 1, 0, 6};
  const auto found = std::search(bytes.begin(), bytes.end(), marker.begin(), marker.end());
  CHECK(found != bytes.end());
  *(found + 4) = 0xff;
  const Capture capture = parse_capture(bytes);
  CHECK_EQUAL(capture.packets.size(), std::size_t{3});
  CHECK_EQUAL(capture.issues.size(), std::size_t{3});
}

TEST("capture/pcapng simple and legacy packet blocks") {
  Bytes file = pcapng_section();
  const auto add = [&file](const Bytes& block) { file.insert(file.end(), block.begin(), block.end()); };
  add(pcapng_block(1, ByteWriter(Endian::little).u16(1).u16(0).u32(20).bytes));
  add(pcapng_block(3, ByteWriter(Endian::little).u32(30).append(Bytes(20, 7)).bytes));
  add(pcapng_block(2, ByteWriter(Endian::little).u16(0).u16(0).u32(0).u32(5).u32(3).u32(9).append(Bytes(3, 8)).bytes));
  const Capture capture = parse_capture(file);
  CHECK_EQUAL(capture.packets.size(), std::size_t{2});
  CHECK_EQUAL(capture.packets[0].data.size(), std::size_t{20});
  CHECK_EQUAL(capture.packets[0].original_length, 30u);
  CHECK_EQUAL(capture.packets[1].data.size(), std::size_t{3});
  CHECK_EQUAL(capture.packets[1].timestamp_ns, std::int64_t{5000});
}

TEST("capture/pcapng new section forgets old interfaces and may change byte order") {
  Bytes file = write_pcapng(small_packets());
  PcapngOptions big;
  big.endian = Endian::big;
  const Bytes second_section = write_pcapng(small_packets(), big);
  file.insert(file.end(), second_section.begin(), second_section.end());
  CHECK_EQUAL(parse_capture(file).packets.size(), std::size_t{6});
  Bytes orphan = write_pcapng({});
  const Bytes section = pcapng_section();
  orphan.insert(orphan.end(), section.begin(), section.end());
  const Bytes packet = pcapng_block(6, ByteWriter(Endian::little).zeros(20).bytes);
  orphan.insert(orphan.end(), packet.begin(), packet.end());
  const Capture capture = parse_capture(orphan);
  CHECK_EQUAL(capture.packets.size(), std::size_t{0});
  CHECK_EQUAL(capture.issues.size(), std::size_t{1});
}

TEST("capture/unknown and empty input is rejected") {
  CHECK(rejects({}));
  CHECK(rejects({1, 2, 3}));
  CHECK(rejects(Bytes(100, 0x41)));
  CHECK(rejects({0xd4, 0xc3, 0xb2, 0xa1, 2, 0}));
}

TEST("capture/every truncation keeps the complete packets") {
  const Packets packets = small_packets();
  for (const bool next_generation : {false, true}) {
    const Bytes whole = next_generation ? write_pcapng(packets) : write_pcap(packets);
    std::size_t previous = 0;
    for (std::size_t length = 24; length < whole.size(); ++length) {
      const Capture capture = parse_capture(Bytes(whole.begin(), whole.begin() + static_cast<std::ptrdiff_t>(length)));
      CHECK(capture.packets.size() < packets.size());
      CHECK(capture.packets.size() >= previous);
      CHECK(capture.issues.size() <= 1);
      previous = capture.packets.size();
    }
    CHECK_EQUAL(previous, packets.size() - 1);
  }
}

TEST("capture/corrupted lengths stop reading and are reported") {
  Bytes pcap = write_pcap(small_packets());
  pcap[24 + 8 + 3] = 0xff;
  const Capture broken = parse_capture(pcap);
  CHECK_EQUAL(broken.packets.size(), std::size_t{0});
  CHECK_EQUAL(broken.issues.size(), std::size_t{1});
  CHECK_EQUAL(broken.issues[0].offset, std::uint64_t{24});

  Bytes trailing = write_pcapng(small_packets());
  trailing[trailing.size() - 4] ^= 0x04;
  const Capture mismatch = parse_capture(trailing);
  CHECK_EQUAL(mismatch.packets.size(), std::size_t{2});
  CHECK_EQUAL(mismatch.issues.size(), std::size_t{1});

  Bytes tiny_block = pcapng_section();
  const Bytes zero_length = ByteWriter(Endian::little).u32(6).u32(0).u32(0).bytes;
  tiny_block.insert(tiny_block.end(), zero_length.begin(), zero_length.end());
  CHECK_EQUAL(parse_capture(tiny_block).issues.size(), std::size_t{1});
}

TEST("capture/missing file is an error") {
  bool thrown = false;
  try {
    load_capture("no-such-capture.pcap");
  } catch (const CaptureError&) {
    thrown = true;
  }
  CHECK(thrown);
}
