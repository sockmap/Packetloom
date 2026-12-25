#include "packetloom/address.hpp"

#include <algorithm>
#include <format>

namespace packetloom {
namespace {

struct ZeroRun {
  std::size_t start = 0;
  std::size_t length = 0;
};

ZeroRun longest_zero_run(const std::array<std::uint16_t, 8>& groups) {
  ZeroRun best;
  std::size_t index = 0;
  while (index < groups.size()) {
    std::size_t end = index;
    while (end < groups.size() && groups[end] == 0) {
      ++end;
    }
    if (end - index > best.length) {
      best = {index, end - index};
    }
    index = std::max(end, index + 1);
  }
  return best.length >= 2 ? best : ZeroRun{};
}

std::string join_groups(const std::array<std::uint16_t, 8>& groups, std::size_t from, std::size_t to) {
  std::string text;
  for (std::size_t i = from; i < to; ++i) {
    text += std::format("{}{:x}", i == from ? "" : ":", groups[i]);
  }
  return text;
}

}

IpAddress IpAddress::from_v4(ByteView bytes) noexcept {
  IpAddress address;
  std::copy_n(bytes.begin(), std::min<std::size_t>(bytes.size(), 4), address.bytes_.begin());
  return address;
}

IpAddress IpAddress::from_v6(ByteView bytes) noexcept {
  IpAddress address;
  std::copy_n(bytes.begin(), std::min<std::size_t>(bytes.size(), 16), address.bytes_.begin());
  address.v6_ = true;
  return address;
}

std::string IpAddress::to_string() const {
  if (!v6_) {
    return std::format("{}.{}.{}.{}", bytes_[0], bytes_[1], bytes_[2], bytes_[3]);
  }
  std::array<std::uint16_t, 8> groups{};
  for (std::size_t i = 0; i < groups.size(); ++i) {
    groups[i] = static_cast<std::uint16_t>((bytes_[i * 2] << 8) | bytes_[i * 2 + 1]);
  }
  const bool mapped = std::all_of(groups.begin(), groups.begin() + 5, [](std::uint16_t g) { return g == 0; }) &&
                      groups[5] == 0xffff;
  if (mapped) {
    return std::format("::ffff:{}.{}.{}.{}", bytes_[12], bytes_[13], bytes_[14], bytes_[15]);
  }
  const ZeroRun run = longest_zero_run(groups);
  if (run.length == 0) {
    return join_groups(groups, 0, groups.size());
  }
  return join_groups(groups, 0, run.start) + "::" + join_groups(groups, run.start + run.length, groups.size());
}

std::string MacAddress::to_string() const {
  return std::format("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", bytes[0], bytes[1], bytes[2], bytes[3], bytes[4],
                     bytes[5]);
}

std::string format_endpoint(const IpAddress& address, std::uint16_t port) {
  return address.is_v6() ? std::format("[{}]:{}", address.to_string(), port)
                         : std::format("{}:{}", address.to_string(), port);
}

}
