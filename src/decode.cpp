#include "packetloom/decode.hpp"

#include <algorithm>

namespace packetloom {
namespace {

constexpr std::uint32_t link_null = 0;
constexpr std::uint32_t link_ethernet = 1;
constexpr std::uint32_t link_raw = 101;
constexpr std::uint32_t link_loop = 108;
constexpr std::uint32_t link_linux_cooked = 113;
constexpr std::uint32_t link_ipv4 = 228;
constexpr std::uint32_t link_ipv6 = 229;
constexpr std::uint32_t link_linux_cooked_v2 = 276;

constexpr std::uint16_t ether_ipv4 = 0x0800;
constexpr std::uint16_t ether_ipv6 = 0x86dd;

constexpr std::uint8_t protocol_hop_by_hop = 0;
constexpr std::uint8_t protocol_icmp = 1;
constexpr std::uint8_t protocol_tcp = 6;
constexpr std::uint8_t protocol_udp = 17;
constexpr std::uint8_t protocol_routing = 43;
constexpr std::uint8_t protocol_fragment = 44;
constexpr std::uint8_t protocol_authentication = 51;
constexpr std::uint8_t protocol_icmpv6 = 58;
constexpr std::uint8_t protocol_no_next = 59;
constexpr std::uint8_t protocol_destination_options = 60;

struct NetworkPayload {
  ByteView captured;
  std::uint32_t wire_length = 0;
};

bool is_vlan_tag(std::uint16_t ether_type) {
  return ether_type == 0x8100 || ether_type == 0x88a8 || ether_type == 0x9100;
}

bool internet_checksum_valid(ByteView header) {
  std::uint32_t sum = 0;
  for (std::size_t i = 0; i + 1 < header.size(); i += 2) {
    sum += static_cast<std::uint32_t>((header[i] << 8) | header[i + 1]);
  }
  while ((sum >> 16) != 0) {
    sum = (sum & 0xffff) + (sum >> 16);
  }
  return sum == 0xffff;
}

NetworkPayload clip(ByteView available, std::size_t declared) {
  return {available.first(std::min(available.size(), declared)), static_cast<std::uint32_t>(declared)};
}

void decode_tcp(NetworkPayload network, DecodedPacket& packet) {
  ByteReader reader(network.captured);
  packet.source_port = reader.u16();
  packet.destination_port = reader.u16();
  packet.tcp.sequence = reader.u32();
  packet.tcp.acknowledgement = reader.u32();
  const std::size_t header_length = std::size_t{reader.u8()} / 16 * 4;
  packet.tcp.flags = reader.u8();
  packet.tcp.window = reader.u16();
  reader.skip(4);
  if (!reader.ok()) {
    packet.problem = DecodeProblem::truncated_transport;
    return;
  }
  if (header_length < 20 || header_length > network.wire_length) {
    packet.problem = DecodeProblem::invalid_transport;
    return;
  }
  reader.skip(header_length - 20);
  if (!reader.ok()) {
    packet.problem = DecodeProblem::truncated_transport;
    return;
  }
  packet.transport = Transport::tcp;
  packet.payload = reader.rest();
  packet.payload_wire_length = network.wire_length - static_cast<std::uint32_t>(header_length);
}

void decode_udp(NetworkPayload network, DecodedPacket& packet) {
  ByteReader reader(network.captured);
  packet.source_port = reader.u16();
  packet.destination_port = reader.u16();
  const std::uint16_t declared = reader.u16();
  reader.skip(2);
  if (!reader.ok()) {
    packet.problem = DecodeProblem::truncated_transport;
    return;
  }
  const std::uint32_t length = declared == 0 ? network.wire_length : declared;
  if (length < 8 || (length > network.wire_length && !packet.fragment)) {
    packet.problem = DecodeProblem::invalid_transport;
    return;
  }
  const NetworkPayload payload = clip(reader.rest(), length - 8);
  packet.transport = Transport::udp;
  packet.payload = payload.captured;
  packet.payload_wire_length = payload.wire_length;
}

bool is_icmp_error(Transport transport, std::uint8_t type) {
  if (transport == Transport::icmp) {
    return type == 3 || type == 11 || type == 12;
  }
  return type >= 1 && type <= 4;
}

std::optional<QuotedPacket> read_quoted(ByteView data, bool v6) {
  ByteReader reader(data);
  QuotedPacket quoted;
  std::uint8_t protocol = 0;
  if (v6) {
    reader.skip(6);
    protocol = reader.u8();
    reader.skip(1);
    quoted.source = IpAddress::from_v6(reader.bytes(16));
    quoted.destination = IpAddress::from_v6(reader.bytes(16));
  } else {
    const std::size_t header_length = std::size_t{reader.u8()} % 16 * 4;
    reader.skip(8);
    protocol = reader.u8();
    reader.skip(2);
    quoted.source = IpAddress::from_v4(reader.bytes(4));
    quoted.destination = IpAddress::from_v4(reader.bytes(4));
    if (header_length < 20) {
      return std::nullopt;
    }
    reader.skip(header_length - 20);
  }
  if (protocol != protocol_tcp && protocol != protocol_udp) {
    return std::nullopt;
  }
  quoted.transport = protocol == protocol_tcp ? Transport::tcp : Transport::udp;
  quoted.source_port = reader.u16();
  quoted.destination_port = reader.u16();
  return reader.ok() ? std::optional(quoted) : std::nullopt;
}

void decode_icmp(NetworkPayload network, Transport transport, DecodedPacket& packet) {
  ByteReader reader(network.captured);
  packet.icmp.type = reader.u8();
  packet.icmp.code = reader.u8();
  reader.skip(2);
  if (!reader.ok()) {
    packet.problem = DecodeProblem::truncated_transport;
    return;
  }
  packet.transport = transport;
  packet.payload = reader.rest();
  packet.payload_wire_length = network.wire_length - 4;
  if (is_icmp_error(transport, packet.icmp.type)) {
    reader.skip(4);
    packet.icmp.quoted = reader.ok() ? read_quoted(reader.rest(), transport == Transport::icmpv6) : std::nullopt;
  }
}

void decode_transport(NetworkPayload network, DecodedPacket& packet) {
  switch (packet.ip_protocol) {
    case protocol_tcp:
      decode_tcp(network, packet);
      return;
    case protocol_udp:
      decode_udp(network, packet);
      return;
    case protocol_icmp:
      decode_icmp(network, Transport::icmp, packet);
      return;
    case protocol_icmpv6:
      decode_icmp(network, Transport::icmpv6, packet);
      return;
    default:
      packet.transport = Transport::other;
      packet.payload = network.captured;
      packet.payload_wire_length = network.wire_length;
  }
}

void decode_ipv4(ByteView data, DecodedPacket& packet) {
  ByteReader reader(data);
  const std::uint8_t version_and_length = reader.u8();
  reader.skip(1);
  const std::uint16_t declared_length = reader.u16();
  reader.skip(2);
  const std::uint16_t fragment_field = reader.u16();
  packet.hop_limit = reader.u8();
  packet.ip_protocol = reader.u8();
  reader.skip(2);
  const ByteView source = reader.bytes(4);
  const ByteView destination = reader.bytes(4);
  if (!reader.ok()) {
    packet.problem = DecodeProblem::truncated_network;
    return;
  }
  const std::size_t header_length = std::size_t{version_and_length} % 16 * 4;
  const std::size_t total_length = declared_length == 0 ? data.size() : declared_length;
  if (version_and_length / 16 != 4 || header_length < 20 || total_length < header_length) {
    packet.problem = DecodeProblem::invalid_network;
    return;
  }
  if (header_length > data.size()) {
    packet.problem = DecodeProblem::truncated_network;
    return;
  }
  packet.has_ip = true;
  packet.source = IpAddress::from_v4(source);
  packet.destination = IpAddress::from_v4(destination);
  packet.header_checksum_valid = internet_checksum_valid(data.first(header_length));
  const bool more_fragments = (fragment_field & 0x2000) != 0;
  packet.later_fragment = (fragment_field & 0x1fff) != 0;
  packet.fragment = more_fragments || packet.later_fragment;
  const NetworkPayload payload = clip(data.subspan(header_length), total_length - header_length);
  if (packet.later_fragment) {
    packet.payload = payload.captured;
    packet.payload_wire_length = payload.wire_length;
    return;
  }
  decode_transport(payload, packet);
}

bool is_extension_header(std::uint8_t protocol) {
  return protocol == protocol_hop_by_hop || protocol == protocol_routing || protocol == protocol_fragment ||
         protocol == protocol_authentication || protocol == protocol_destination_options;
}

void skip_extension_header(ByteReader& reader, DecodedPacket& packet) {
  const std::uint8_t current = packet.ip_protocol;
  packet.ip_protocol = reader.u8();
  const std::size_t length = reader.u8();
  if (current == protocol_fragment) {
    const std::uint16_t field = reader.u16();
    reader.skip(4);
    packet.later_fragment = (field & 0xfff8) != 0;
    packet.fragment = packet.later_fragment || (field & 1) != 0;
  } else if (current == protocol_authentication) {
    reader.skip((length + 2) * 4 - 2);
  } else {
    reader.skip((length + 1) * 8 - 2);
  }
}

void decode_ipv6(ByteView data, DecodedPacket& packet) {
  ByteReader reader(data);
  const std::uint8_t version = reader.u8() / 16;
  reader.skip(3);
  const std::uint16_t declared_length = reader.u16();
  packet.ip_protocol = reader.u8();
  packet.hop_limit = reader.u8();
  const ByteView source = reader.bytes(16);
  const ByteView destination = reader.bytes(16);
  if (!reader.ok()) {
    packet.problem = DecodeProblem::truncated_network;
    return;
  }
  if (version != 6) {
    packet.problem = DecodeProblem::invalid_network;
    return;
  }
  packet.has_ip = true;
  packet.source = IpAddress::from_v6(source);
  packet.destination = IpAddress::from_v6(destination);
  const bool unspecified = declared_length == 0 && packet.ip_protocol != protocol_no_next;
  const NetworkPayload payload = clip(reader.rest(), unspecified ? reader.remaining() : declared_length);
  ByteReader extensions(payload.captured);
  while (extensions.ok() && !packet.later_fragment && is_extension_header(packet.ip_protocol)) {
    skip_extension_header(extensions, packet);
  }
  if (!extensions.ok()) {
    packet.problem = DecodeProblem::truncated_network;
    return;
  }
  const NetworkPayload inner{extensions.rest(),
                             payload.wire_length - static_cast<std::uint32_t>(extensions.position())};
  if (packet.later_fragment || packet.ip_protocol == protocol_no_next) {
    packet.payload = inner.captured;
    packet.payload_wire_length = inner.wire_length;
    return;
  }
  decode_transport(inner, packet);
}

void decode_network(std::uint16_t ether_type, ByteView data, DecodedPacket& packet) {
  packet.ether_type = ether_type;
  if (ether_type == ether_ipv4) {
    decode_ipv4(data, packet);
  } else if (ether_type == ether_ipv6) {
    decode_ipv6(data, packet);
  }
}

void decode_tagged(std::uint16_t ether_type, ByteReader& reader, DecodedPacket& packet) {
  while (reader.ok() && is_vlan_tag(ether_type) && packet.vlan_count < packet.vlan_ids.size()) {
    const std::uint16_t tag = reader.u16();
    ether_type = reader.u16();
    if (reader.ok()) {
      packet.vlan_ids[packet.vlan_count++] = tag & 0x0fff;
    }
  }
  if (!reader.ok()) {
    packet.problem = DecodeProblem::truncated_link;
    return;
  }
  decode_network(ether_type, reader.rest(), packet);
}

void decode_ethernet(ByteView data, DecodedPacket& packet) {
  ByteReader reader(data);
  const ByteView destination = reader.bytes(6);
  const ByteView source = reader.bytes(6);
  const std::uint16_t ether_type = reader.u16();
  if (!reader.ok()) {
    packet.problem = DecodeProblem::truncated_link;
    return;
  }
  EthernetFields fields;
  std::copy(source.begin(), source.end(), fields.source.bytes.begin());
  std::copy(destination.begin(), destination.end(), fields.destination.bytes.begin());
  packet.ethernet = fields;
  decode_tagged(ether_type, reader, packet);
}

void decode_linux_cooked(ByteView data, bool second_version, DecodedPacket& packet) {
  ByteReader reader(data);
  std::uint16_t ether_type = 0;
  if (second_version) {
    ether_type = reader.u16();
    reader.skip(18);
  } else {
    reader.skip(14);
    ether_type = reader.u16();
  }
  decode_tagged(ether_type, reader, packet);
}

void decode_raw(ByteView data, DecodedPacket& packet) {
  if (data.empty()) {
    packet.problem = DecodeProblem::truncated_link;
    return;
  }
  const std::uint8_t version = data[0] / 16;
  if (version != 4 && version != 6) {
    packet.problem = DecodeProblem::invalid_network;
    return;
  }
  decode_network(version == 6 ? ether_ipv6 : ether_ipv4, data, packet);
}

void decode_loopback(ByteView data, DecodedPacket& packet) {
  if (data.size() < 4) {
    packet.problem = DecodeProblem::truncated_link;
    return;
  }
  decode_raw(data.subspan(4), packet);
}

}

DecodedPacket decode_packet(std::uint32_t link_type, ByteView data) noexcept {
  DecodedPacket packet;
  switch (link_type) {
    case link_ethernet:
      decode_ethernet(data, packet);
      break;
    case link_null:
    case link_loop:
      decode_loopback(data, packet);
      break;
    case link_raw:
    case 12:
    case 14:
    case link_ipv4:
    case link_ipv6:
      decode_raw(data, packet);
      break;
    case link_linux_cooked:
      decode_linux_cooked(data, false, packet);
      break;
    case link_linux_cooked_v2:
      decode_linux_cooked(data, true, packet);
      break;
    default:
      packet.problem = DecodeProblem::unsupported_link;
  }
  return packet;
}

const char* transport_name(Transport transport) noexcept {
  switch (transport) {
    case Transport::tcp:
      return "tcp";
    case Transport::udp:
      return "udp";
    case Transport::icmp:
      return "icmp";
    case Transport::icmpv6:
      return "icmpv6";
    case Transport::other:
      return "other";
    default:
      return "none";
  }
}

const char* problem_name(DecodeProblem problem) noexcept {
  switch (problem) {
    case DecodeProblem::unsupported_link:
      return "unsupported_link";
    case DecodeProblem::truncated_link:
      return "truncated_link";
    case DecodeProblem::truncated_network:
      return "truncated_network";
    case DecodeProblem::invalid_network:
      return "invalid_network";
    case DecodeProblem::truncated_transport:
      return "truncated_transport";
    case DecodeProblem::invalid_transport:
      return "invalid_transport";
    default:
      return "none";
  }
}

}
