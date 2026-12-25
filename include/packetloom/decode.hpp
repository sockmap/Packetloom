#pragma once

#include <array>
#include <cstdint>
#include <optional>

#include "packetloom/address.hpp"
#include "packetloom/byte_reader.hpp"

namespace packetloom {

enum class Transport : std::uint8_t { none, tcp, udp, icmp, icmpv6, other };

enum class DecodeProblem : std::uint8_t {
  none,
  unsupported_link,
  truncated_link,
  truncated_network,
  invalid_network,
  truncated_transport,
  invalid_transport,
};

namespace tcp_flag {
inline constexpr std::uint8_t fin = 0x01;
inline constexpr std::uint8_t syn = 0x02;
inline constexpr std::uint8_t rst = 0x04;
inline constexpr std::uint8_t psh = 0x08;
inline constexpr std::uint8_t ack = 0x10;
inline constexpr std::uint8_t urg = 0x20;
}

struct EthernetFields {
  MacAddress source;
  MacAddress destination;
};

struct TcpFields {
  std::uint32_t sequence = 0;
  std::uint32_t acknowledgement = 0;
  std::uint16_t window = 0;
  std::uint8_t flags = 0;

  [[nodiscard]] bool has(std::uint8_t mask) const noexcept { return (flags & mask) == mask; }
};

struct QuotedPacket {
  IpAddress source;
  IpAddress destination;
  Transport transport = Transport::none;
  std::uint16_t source_port = 0;
  std::uint16_t destination_port = 0;
};

struct IcmpFields {
  std::uint8_t type = 0;
  std::uint8_t code = 0;
  std::optional<QuotedPacket> quoted;
};

struct DecodedPacket {
  std::optional<EthernetFields> ethernet;
  std::array<std::uint16_t, 4> vlan_ids{};
  std::uint8_t vlan_count = 0;
  std::uint16_t ether_type = 0;

  bool has_ip = false;
  IpAddress source;
  IpAddress destination;
  std::uint8_t hop_limit = 0;
  std::uint8_t ip_protocol = 0;
  bool fragment = false;
  bool later_fragment = false;
  bool header_checksum_valid = true;

  Transport transport = Transport::none;
  std::uint16_t source_port = 0;
  std::uint16_t destination_port = 0;
  TcpFields tcp;
  IcmpFields icmp;

  ByteView payload;
  std::uint32_t payload_wire_length = 0;
  DecodeProblem problem = DecodeProblem::none;
};

DecodedPacket decode_packet(std::uint32_t link_type, ByteView data) noexcept;

const char* transport_name(Transport transport) noexcept;
const char* problem_name(DecodeProblem problem) noexcept;

}
