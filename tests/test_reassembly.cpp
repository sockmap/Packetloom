#include <algorithm>

#include "harness.hpp"
#include "packetloom/reassembly.hpp"
#include "random.hpp"

using namespace packetloom;
using packetloom::synth::Random;

namespace {

using Bytes = std::vector<std::uint8_t>;

class Collector : public StreamSink {
 public:
  void on_data(ByteView view) override { data.insert(data.end(), view.begin(), view.end()); }
  void on_gap(std::uint64_t missing) override { gaps.push_back(missing); }

  Bytes data;
  std::vector<std::uint64_t> gaps;
};

Bytes text(std::string_view value) {
  return Bytes(value.begin(), value.end());
}

void add(StreamAssembler& assembler, std::uint32_t sequence, const Bytes& data, StreamSink& sink) {
  assembler.add(sequence, data, static_cast<std::uint32_t>(data.size()), sink);
}

}

TEST("reassembly/in order") {
  StreamAssembler assembler;
  Collector sink;
  assembler.start(10);
  add(assembler, 10, text("abc"), sink);
  add(assembler, 13, text("def"), sink);
  CHECK(sink.data == text("abcdef"));
  CHECK_EQUAL(assembler.stats().out_of_order_segments, std::uint64_t{0});
}

TEST("reassembly/out of order across sequence wraparound") {
  StreamAssembler assembler;
  Collector sink;
  assembler.start(0xfffffffe);
  add(assembler, 4, text("ghi"), sink);
  add(assembler, 1, text("def"), sink);
  CHECK(sink.data.empty());
  add(assembler, 0xfffffffe, text("abc"), sink);
  CHECK(sink.data == text("abcdefghi"));
  CHECK_EQUAL(assembler.stats().out_of_order_segments, std::uint64_t{2});
}

TEST("reassembly/first copy wins and conflicts are counted") {
  StreamAssembler assembler;
  Collector sink;
  assembler.start(0);
  add(assembler, 4, text("efgh"), sink);
  add(assembler, 2, text("cdXXXXij"), sink);
  add(assembler, 0, text("ab"), sink);
  CHECK(sink.data == text("abcdefghij"));
  CHECK_EQUAL(assembler.stats().conflicting_bytes, std::uint64_t{4});
  add(assembler, 0, text("abZ"), sink);
  CHECK_EQUAL(assembler.stats().conflicting_bytes, std::uint64_t{5});
  CHECK_EQUAL(assembler.stats().retransmitted_bytes, std::uint64_t{7});
}

TEST("reassembly/one segment covering many islands") {
  StreamAssembler assembler;
  Collector sink;
  assembler.start(0);
  add(assembler, 2, text("c"), sink);
  add(assembler, 4, text("e"), sink);
  add(assembler, 6, text("g"), sink);
  add(assembler, 1, text("bcdefgh"), sink);
  add(assembler, 0, text("a"), sink);
  CHECK(sink.data == text("abcdefgh"));
  CHECK_EQUAL(assembler.stats().conflicting_bytes, std::uint64_t{0});
}

TEST("reassembly/gaps are reported at the end") {
  StreamAssembler assembler;
  Collector sink;
  assembler.start(0);
  add(assembler, 0, text("ab"), sink);
  add(assembler, 5, text("fg"), sink);
  add(assembler, 9, text("j"), sink);
  CHECK(sink.data == text("ab"));
  assembler.finish(sink);
  CHECK(sink.data == text("abfgj"));
  CHECK(sink.gaps == std::vector<std::uint64_t>({3, 2}));
  CHECK_EQUAL(assembler.stats().missing_bytes, std::uint64_t{5});
}

TEST("reassembly/bytes cut by the snap length become a gap") {
  StreamAssembler assembler;
  Collector sink;
  assembler.start(0);
  assembler.add(0, text("ab"), 10, sink);
  add(assembler, 10, text("k"), sink);
  CHECK(sink.data == text("abk"));
  CHECK(sink.gaps == std::vector<std::uint64_t>({8}));
}

TEST("reassembly/keep alives and far away segments are ignored") {
  StreamAssembler assembler;
  Collector sink;
  assembler.start(100);
  add(assembler, 100, text("abc"), sink);
  add(assembler, 102, {0}, sink);
  CHECK_EQUAL(assembler.stats().conflicting_bytes, std::uint64_t{0});
  add(assembler, 103 + 0x50000000u, text("zzz"), sink);
  CHECK_EQUAL(assembler.stats().rejected_segments, std::uint64_t{1});
  assembler.finish(sink);
  CHECK(sink.data == text("abc"));
}

TEST("reassembly/buffer limit forces progress") {
  StreamAssembler assembler(4096);
  Collector sink;
  assembler.start(0);
  for (std::uint32_t i = 0; i < 1000; ++i) {
    add(assembler, 1 + i * 2, {static_cast<std::uint8_t>(i)}, sink);
  }
  CHECK(sink.data.size() > 900);
  assembler.finish(sink);
  CHECK_EQUAL(sink.data.size(), std::size_t{1000});
  CHECK_EQUAL(assembler.stats().missing_bytes, std::uint64_t{1000});
}

TEST("reassembly/random segmentation always rebuilds the stream") {
  Random random(99);
  for (int round = 0; round < 400; ++round) {
    const Bytes stream = random.bytes(1 + random.below(3000));
    const auto base = static_cast<std::uint32_t>(random.next());
    std::vector<std::pair<std::size_t, std::size_t>> pieces;
    for (std::size_t offset = 0; offset < stream.size();) {
      const std::size_t length = std::min<std::size_t>(1 + random.below(200), stream.size() - offset);
      pieces.emplace_back(offset, length);
      offset += length;
    }
    const std::size_t extra = random.below(20);
    for (std::size_t i = 0; i < extra; ++i) {
      const std::size_t offset = random.below(stream.size());
      pieces.emplace_back(offset, 1 + random.below(stream.size() - offset));
    }
    for (std::size_t i = pieces.size(); i > 1; --i) {
      std::swap(pieces[i - 1], pieces[random.below(i)]);
    }
    StreamAssembler assembler;
    Collector sink;
    assembler.start(base);
    for (const auto& [offset, length] : pieces) {
      const Bytes data(stream.begin() + static_cast<std::ptrdiff_t>(offset),
                       stream.begin() + static_cast<std::ptrdiff_t>(offset + length));
      add(assembler, base + static_cast<std::uint32_t>(offset), data, sink);
    }
    CHECK(sink.data == stream);
    CHECK(sink.gaps.empty());
    CHECK_EQUAL(assembler.stats().conflicting_bytes, std::uint64_t{0});
  }
}
