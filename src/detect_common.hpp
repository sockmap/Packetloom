#pragma once

#include <algorithm>
#include <cstdint>
#include <unordered_map>
#include <utility>
#include <vector>

#include "packetloom/finding.hpp"

namespace packetloom::detail {

struct TimedKey {
  std::int64_t time_ns = 0;
  std::uint64_t key = 0;
};

inline std::int64_t to_nanoseconds(double seconds) {
  return static_cast<std::int64_t>(seconds * 1e9);
}

inline double to_seconds(std::int64_t nanoseconds) {
  return static_cast<double>(nanoseconds) / 1e9;
}

inline double share(std::size_t part, std::size_t whole) {
  return whole == 0 ? 0.0 : static_cast<double>(part) / static_cast<double>(whole);
}

struct Activity {
  std::size_t peak = 0;
  std::int64_t first_ns = 0;
  std::int64_t last_ns = 0;

  void note(std::size_t count, std::size_t minimum, std::int64_t window_start_ns, std::int64_t time_ns) {
    if (count >= minimum) {
      first_ns = peak < minimum ? window_start_ns : first_ns;
      last_ns = time_ns;
    }
    peak = std::max(peak, count);
  }

  [[nodiscard]] bool contains(std::int64_t time_ns) const { return time_ns >= first_ns && time_ns <= last_ns; }
};

inline Activity measure_distinct(std::vector<TimedKey> events, std::int64_t window_ns, std::size_t minimum) {
  std::sort(events.begin(), events.end(),
            [](const TimedKey& left, const TimedKey& right) { return left.time_ns < right.time_ns; });
  std::unordered_map<std::uint64_t, std::size_t> counts;
  Activity activity;
  std::size_t oldest = 0;
  for (const TimedKey& event : events) {
    ++counts[event.key];
    while (event.time_ns - events[oldest].time_ns > window_ns) {
      const auto expired = counts.find(events[oldest].key);
      if (--expired->second == 0) {
        counts.erase(expired);
      }
      ++oldest;
    }
    activity.note(counts.size(), minimum, events[oldest].time_ns, event.time_ns);
  }
  return activity;
}

inline void attach_flows(Finding& finding, const std::vector<std::uint64_t>& flow_ids) {
  constexpr std::size_t max_references = 50;
  finding.flow_count = flow_ids.size();
  finding.flow_ids.assign(flow_ids.begin(),
                          flow_ids.begin() + static_cast<std::ptrdiff_t>(std::min(flow_ids.size(), max_references)));
}

}
