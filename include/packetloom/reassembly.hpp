#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <vector>

#include "packetloom/byte_reader.hpp"

namespace packetloom {

class StreamSink {
 public:
  virtual ~StreamSink() = default;
  virtual void on_data(ByteView data) = 0;
  virtual void on_gap(std::uint64_t missing_bytes) = 0;
};

struct ReassemblyStats {
  std::uint64_t delivered_bytes = 0;
  std::uint64_t retransmitted_bytes = 0;
  std::uint64_t conflicting_bytes = 0;
  std::uint64_t out_of_order_segments = 0;
  std::uint64_t rejected_segments = 0;
  std::uint64_t gaps = 0;
  std::uint64_t missing_bytes = 0;
};

class StreamAssembler {
 public:
  static constexpr std::size_t default_buffer_limit = 1024 * 1024;

  explicit StreamAssembler(std::size_t buffer_limit = default_buffer_limit) : buffer_limit_(buffer_limit) {}

  void start(std::uint32_t first_sequence) noexcept;
  void add(std::uint32_t sequence, ByteView data, std::uint32_t wire_length, StreamSink& sink);
  void finish(StreamSink& sink);

  [[nodiscard]] bool started() const noexcept { return started_; }
  [[nodiscard]] const ReassemblyStats& stats() const noexcept { return stats_; }

 private:
  struct Segment {
    std::vector<std::uint8_t> data;
    std::int64_t length = 0;
    bool lost = false;
  };
  using Pending = std::map<std::int64_t, Segment>;

  void insert(std::int64_t offset, ByteView data, std::int64_t length, bool lost, StreamSink& sink);
  void insert_pieces(std::int64_t offset, ByteView data, std::int64_t length, bool lost);
  void store(std::int64_t offset, ByteView data, std::int64_t length, bool lost);
  void compare_delivered(std::int64_t offset, ByteView data);
  void compare_pending(std::int64_t offset, ByteView data, std::int64_t segment_offset, const Segment& segment);
  void deliver(ByteView data, StreamSink& sink);
  void skip_missing(std::int64_t length, StreamSink& sink);
  void drain(StreamSink& sink);
  void skip_to_first_pending(StreamSink& sink);
  void remember(ByteView data);

  std::size_t buffer_limit_;
  std::size_t buffered_ = 0;
  std::uint32_t first_sequence_ = 0;
  std::int64_t next_offset_ = 0;
  bool started_ = false;
  Pending pending_;
  std::vector<std::uint8_t> history_;
  ReassemblyStats stats_;
};

}
