#include <algorithm>

#include "harness.hpp"
#include "json_check.hpp"
#include "packetloom/analysis.hpp"
#include "packetloom/report.hpp"
#include "scenarios.hpp"

using namespace packetloom;
using namespace packetloom::synth;
using packetloom::testing::is_valid_json;

namespace {

constexpr std::array<std::uint8_t, 8> interesting{0x00, 0x01, 0x7f, 0x80, 0xc0, 0xff, 0x40, 0x3f};

void mutate_once(Bytes& bytes, Random& random) {
  if (bytes.empty()) {
    bytes.push_back(static_cast<std::uint8_t>(random.next()));
    return;
  }
  const std::size_t position = random.below(bytes.size());
  const auto here = bytes.begin() + static_cast<std::ptrdiff_t>(position);
  const std::size_t span = std::min<std::size_t>(1 + random.below(24), bytes.size() - position);
  switch (random.below(7)) {
    case 0:
      *here ^= static_cast<std::uint8_t>(1u << random.below(8));
      break;
    case 1:
      *here = interesting[random.below(interesting.size())];
      break;
    case 2:
      *here = static_cast<std::uint8_t>(random.next());
      break;
    case 3:
      bytes.resize(position);
      break;
    case 4:
      bytes.erase(here, here + static_cast<std::ptrdiff_t>(span));
      break;
    case 5: {
      const Bytes copy(here, here + static_cast<std::ptrdiff_t>(span));
      const auto target = bytes.begin() + static_cast<std::ptrdiff_t>(random.below(bytes.size() + 1));
      bytes.insert(target, copy.begin(), copy.end());
      break;
    }
    default:
      std::fill_n(here, span, interesting[random.below(interesting.size())]);
  }
}

Bytes mutate(Bytes bytes, Random& random) {
  const std::uint64_t rounds = 1 + random.below(8);
  for (std::uint64_t i = 0; i < rounds; ++i) {
    mutate_once(bytes, random);
  }
  return bytes;
}

void analyse_everything(const Bytes& bytes) {
  Capture capture;
  try {
    capture = parse_capture(bytes);
  } catch (const CaptureError&) {
    return;
  }
  CHECK(capture.packets.size() <= bytes.size() / 16 + 1);
  for (const CapturedPacket& packet : capture.packets) {
    const Bytes exact(packet.data.begin(), packet.data.end());
    const DecodedPacket decoded = decode_packet(packet.link_type, exact);
    CHECK(decoded.payload.size() <= decoded.payload_wire_length);
  }
  const Analysis analysis = analyze(capture, {});
  CHECK_EQUAL(analysis.packets, capture.packets.size());
  std::uint64_t in_flows = 0;
  for (const Flow& flow : analysis.flows) {
    in_flows += flow.client.packets + flow.server.packets;
    CHECK(flow.client.stream.delivered_bytes <= bytes.size());
  }
  CHECK(in_flows <= analysis.packets);
  CHECK(is_valid_json(analysis_to_json(analysis, {})));
}

std::vector<Bytes> seed_captures() {
  PcapOptions big;
  big.endian = Endian::big;
  PcapngOptions binary;
  binary.resolution = 0x80 | 20;
  binary.include_unknown_block = true;
  return {
      write_pcap(assorted_protocols(default_start)),
      write_pcap(assorted_protocols(default_start), big),
      write_pcapng(assorted_protocols(default_start)),
      write_pcapng(assorted_protocols(default_start), binary),
      write_pcapng(beacon(Random(1), default_start, 2, 10 * second, 0.0)),
      write_pcap(dns_tunnel(Random(2), default_start, 4)),
      write_pcap(overlapping_stream(default_start)),
  };
}

}

TEST("fuzz/mutated capture files") {
  Random random(0x5eed);
  for (const Bytes& seed : seed_captures()) {
    for (int i = 0; i < 3000; ++i) {
      analyse_everything(mutate(seed, random));
    }
  }
}

TEST("fuzz/mutated packets inside intact files") {
  Random random(0xf00d);
  Packets seed = assorted_protocols(default_start);
  const Packets stream = overlapping_stream(default_start + second);
  seed.insert(seed.end(), stream.begin(), stream.end());
  for (int i = 0; i < 6000; ++i) {
    Packets packets = seed;
    for (int changes = 0; changes < 4; ++changes) {
      Bytes& data = packets[random.below(packets.size())].data;
      data = mutate(std::move(data), random);
    }
    analyse_everything(write_pcap(packets));
  }
}

TEST("fuzz/mutated dns messages") {
  Random random(0xd15);
  const std::vector<Bytes> seeds = {
      dns_query(1, "www.example.com", 1),
      dns_response(2, "a.b.example.org", 255, 0,
                   {{5, {3, 'w', 'w', 'w', 0xc0, 12}}, {16, dns_text("some text")}, {33, Bytes(12, 0)}, {28, Bytes(16, 1)}}),
  };
  for (const Bytes& seed : seeds) {
    for (int i = 0; i < 60000; ++i) {
      const auto message = parse_dns(mutate(seed, random));
      CHECK(!message || (message->questions.size() <= 16 && message->answers.size() <= 32));
      for (const DnsQuestion& question : message ? message->questions : std::vector<DnsQuestion>{}) {
        CHECK(question.name.size() <= 255 * 4);
      }
    }
  }
}

TEST("fuzz/mutated client hellos") {
  Random random(0x715);
  HelloOptions options;
  options.server_name = "fuzz.example.com";
  options.alpn = {"h2"};
  options.record_size = 40;
  const Bytes seed = client_hello(options);
  for (int i = 0; i < 60000; ++i) {
    const TlsParseResult result = parse_client_hello(mutate(seed, random));
    CHECK(result.hello.application_protocols.size() <= 16);
  }
}

TEST("fuzz/random bytes for every link type") {
  Random random(0xabc);
  for (const std::uint32_t link : {0u, 1u, 12u, 101u, 108u, 113u, 228u, 229u, 276u, 999u}) {
    for (int i = 0; i < 8000; ++i) {
      Bytes data = random.bytes(random.below(120));
      if (!data.empty() && random.below(2) == 0) {
        data[0] = random.below(2) == 0 ? 0x45 : 0x60;
      }
      const DecodedPacket packet = decode_packet(link, data);
      CHECK(packet.payload.size() <= data.size());
    }
  }
}

TEST("fuzz/the same seed gives the same report") {
  const Bytes bytes = write_pcapng(incident_day());
  const std::string first = analysis_to_json(analyze(parse_capture(bytes), {}), {});
  const std::string second_run = analysis_to_json(analyze(parse_capture(bytes), {}), {});
  CHECK(first == second_run);
}
