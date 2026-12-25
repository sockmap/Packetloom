#pragma once

#include <array>
#include <compare>
#include <cstdint>
#include <string>

#include "packetloom/byte_reader.hpp"

namespace packetloom {

class IpAddress {
 public:
  IpAddress() = default;

  static IpAddress from_v4(ByteView bytes) noexcept;
  static IpAddress from_v6(ByteView bytes) noexcept;

  [[nodiscard]] bool is_v6() const noexcept { return v6_; }
  [[nodiscard]] const std::array<std::uint8_t, 16>& bytes() const noexcept { return bytes_; }
  [[nodiscard]] std::string to_string() const;

  auto operator<=>(const IpAddress&) const = default;

 private:
  std::array<std::uint8_t, 16> bytes_{};
  bool v6_ = false;
};

struct MacAddress {
  std::array<std::uint8_t, 6> bytes{};

  [[nodiscard]] std::string to_string() const;
};

std::string format_endpoint(const IpAddress& address, std::uint16_t port);

}
