#include "packetloom/reassembly.hpp"

#include <algorithm>

namespace packetloom {
namespace {

constexpr std::int64_t max_window = std::int64_t{1} << 30;
constexpr std::size_t history_limit = 16 * 1024;
constexpr std::size_t segment_overhead = 96;

ByteView slice(ByteView data, std::int64_t from, std::int64_t to) {
  const auto size = static_cast<std::int64_t>(data.size());
  const std::int64_t begin = std::clamp<std::int64_t>(from, 0, size);
  const std::int64_t end = std::clamp<std::int64_t>(to, begin, size);
  return data.subspan(static_cast<std::size_t>(begin), static_cast<std::size_t>(end - begin));
}

std::uint64_t count_differences(ByteView left, ByteView right) {
  const std::size_t length = std::min(left.size(), right.size());
  std::uint64_t differences = 0;
  for (std::size_t i = 0; i < length; ++i) {
    differences += left[i] != right[i] ? 1u : 0u;
  }
  return differences;
}

}

void StreamAssembler::start(std::uint32_t first_sequence) noexcept {
  if (!started_) {
    first_sequence_ = first_sequence;
    started_ = true;
  }
}

void StreamAssembler::add(std::uint32_t sequence, ByteView data, std::uint32_t wire_length, StreamSink& sink) {
  if (wire_length == 0) {
    return;
  }
  start(sequence);
  const auto next_sequence = first_sequence_ + static_cast<std::uint32_t>(next_offset_);
  const std::int64_t distance = static_cast<std::int32_t>(sequence - next_sequence);
  const std::int64_t offset = next_offset_ + distance;
  const bool keep_alive = wire_length == 1 && distance == -1;
  if (keep_alive) {
    return;
  }
  if (distance > max_window || distance < -max_window) {
    ++stats_.rejected_segments;
    return;
  }
  if (distance > 0) {
    ++stats_.out_of_order_segments;
  }
  const auto captured = static_cast<std::int64_t>(data.size());
  insert(offset, data, captured, false, sink);
  if (wire_length > data.size()) {
    insert(offset + captured, {}, std::int64_t{wire_length} - captured, true, sink);
  }
  while (buffered_ > buffer_limit_) {
    skip_to_first_pending(sink);
  }
}

void StreamAssembler::finish(StreamSink& sink) {
  while (!pending_.empty()) {
    skip_to_first_pending(sink);
  }
}

void StreamAssembler::insert(std::int64_t offset, ByteView data, std::int64_t length, bool lost, StreamSink& sink) {
  if (offset < next_offset_) {
    const std::int64_t old_length = std::min(length, next_offset_ - offset);
    if (!lost) {
      stats_.retransmitted_bytes += static_cast<std::uint64_t>(old_length);
      compare_delivered(offset, slice(data, 0, old_length));
    }
    data = slice(data, old_length, length);
    offset += old_length;
    length -= old_length;
  }
  if (length == 0) {
    return;
  }
  if (offset == next_offset_ && pending_.empty() && !lost) {
    deliver(data, sink);
    return;
  }
  insert_pieces(offset, data, length, lost);
  drain(sink);
}

void StreamAssembler::insert_pieces(std::int64_t offset, ByteView data, std::int64_t length, bool lost) {
  const std::int64_t end = offset + length;
  auto next = pending_.upper_bound(offset);
  if (next != pending_.begin()) {
    const auto previous = std::prev(next);
    if (previous->first + previous->second.length > offset) {
      next = previous;
    }
  }
  std::int64_t cursor = offset;
  while (cursor < end) {
    const std::int64_t boundary = next == pending_.end() ? end : std::min(end, next->first);
    if (boundary > cursor) {
      store(cursor, slice(data, cursor - offset, boundary - offset), boundary - cursor, lost);
      cursor = boundary;
      continue;
    }
    const std::int64_t overlap_end = std::min(end, next->first + next->second.length);
    if (!lost) {
      stats_.retransmitted_bytes += static_cast<std::uint64_t>(overlap_end - cursor);
      compare_pending(cursor, slice(data, cursor - offset, overlap_end - offset), next->first, next->second);
    }
    cursor = overlap_end;
    ++next;
  }
}

void StreamAssembler::store(std::int64_t offset, ByteView data, std::int64_t length, bool lost) {
  Segment segment;
  segment.data.assign(data.begin(), data.end());
  segment.length = length;
  segment.lost = lost;
  buffered_ += data.size() + segment_overhead;
  pending_.emplace(offset, std::move(segment));
}

void StreamAssembler::compare_delivered(std::int64_t offset, ByteView data) {
  const std::int64_t history_start = next_offset_ - static_cast<std::int64_t>(history_.size());
  const std::int64_t start = std::max(offset, history_start);
  const ByteView incoming = slice(data, start - offset, static_cast<std::int64_t>(data.size()));
  const ByteView known = slice(history_, start - history_start, static_cast<std::int64_t>(history_.size()));
  stats_.conflicting_bytes += count_differences(incoming, known);
}

void StreamAssembler::compare_pending(std::int64_t offset, ByteView data, std::int64_t segment_offset,
                                      const Segment& segment) {
  const std::int64_t from = offset - segment_offset;
  stats_.conflicting_bytes +=
      count_differences(data, slice(segment.data, from, from + static_cast<std::int64_t>(data.size())));
}

void StreamAssembler::deliver(ByteView data, StreamSink& sink) {
  next_offset_ += static_cast<std::int64_t>(data.size());
  stats_.delivered_bytes += data.size();
  remember(data);
  sink.on_data(data);
}

void StreamAssembler::skip_missing(std::int64_t length, StreamSink& sink) {
  next_offset_ += length;
  ++stats_.gaps;
  stats_.missing_bytes += static_cast<std::uint64_t>(length);
  history_.clear();
  sink.on_gap(static_cast<std::uint64_t>(length));
}

void StreamAssembler::drain(StreamSink& sink) {
  while (!pending_.empty() && pending_.begin()->first == next_offset_) {
    const auto node = pending_.extract(pending_.begin());
    const Segment& segment = node.mapped();
    buffered_ -= segment.data.size() + segment_overhead;
    if (segment.lost) {
      skip_missing(segment.length, sink);
    } else {
      deliver(segment.data, sink);
    }
  }
}

void StreamAssembler::skip_to_first_pending(StreamSink& sink) {
  skip_missing(pending_.begin()->first - next_offset_, sink);
  drain(sink);
}

void StreamAssembler::remember(ByteView data) {
  if (data.size() >= history_limit) {
    const ByteView tail = data.last(history_limit);
    history_.assign(tail.begin(), tail.end());
    return;
  }
  history_.insert(history_.end(), data.begin(), data.end());
  if (history_.size() > history_limit * 2) {
    history_.erase(history_.begin(), history_.end() - static_cast<std::ptrdiff_t>(history_limit));
  }
}

}
