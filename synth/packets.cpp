#include "packets.hpp"

#include <algorithm>

namespace packetloom::synth {
namespace {

std::uint16_t internet_checksum(ByteView first, ByteView second = {}) {
  std::uint32_t sum = 0;
  for (const ByteView part : {first, second}) {
    for (std::size_t i = 0; i < part.size(); ++i) {
      sum += i % 2 == 0 ? static_cast<std::uint32_t>(part[i]) << 8 : part[i];
    }
  }
  while ((sum >> 16) != 0) {
    sum = (sum & 0xffff) + (sum >> 16);
  }
  return static_cast<std::uint16_t>(~sum);
}

ByteView address_bytes(const IpAddress& address) {
  return ByteView(address.bytes()).first(address.is_v6() ? 16 : 4);
}

void store_u16(Bytes& bytes, std::size_t offset, std::uint16_t value) {
  bytes[offset] = static_cast<std::uint8_t>(value >> 8);
  bytes[offset + 1] = static_cast<std::uint8_t>(value);
}

Bytes pseudo_header(const Endpoint& source, const Endpoint& destination, std::uint8_t protocol, std::size_t length) {
  ByteWriter writer;
  writer.append(address_bytes(source.address)).append(address_bytes(destination.address));
  writer.u32(length).u16(0).u8(0).u8(protocol);
  return writer.bytes;
}

Bytes extension(std::uint16_t type, const Bytes& data) {
  return ByteWriter().u16(type).u16(data.size()).append(data).bytes;
}

Bytes hello_extensions(const HelloOptions& options) {
  ByteWriter extensions;
  if (!options.server_name.empty()) {
    ByteWriter name;
    name.u16(options.server_name.size() + 3).u8(0).u16(options.server_name.size()).append(options.server_name);
    extensions.append(extension(0, name.bytes));
  }
  if (!options.alpn.empty()) {
    ByteWriter list;
    for (const std::string& protocol : options.alpn) {
      list.u8(protocol.size()).append(protocol);
    }
    extensions.append(extension(16, ByteWriter().u16(list.bytes.size()).append(list.bytes).bytes));
  }
  if (options.tls13) {
    extensions.append(extension(43, ByteWriter().u8(6).u16(0x3a3a).u16(0x0304).u16(0x0303).bytes));
  }
  if (options.padding > 0) {
    extensions.append(extension(21, Bytes(options.padding)));
  }
  return extensions.bytes;
}

}

ByteWriter& ByteWriter::integer(std::uint64_t value, std::size_t width) {
  for (std::size_t i = 0; i < width; ++i) {
    const std::size_t shift = endian_ == Endian::big ? width - 1 - i : i;
    bytes.push_back(static_cast<std::uint8_t>(value >> (shift * 8)));
  }
  return *this;
}

ByteWriter& ByteWriter::append(ByteView view) {
  bytes.insert(bytes.end(), view.begin(), view.end());
  return *this;
}

ByteWriter& ByteWriter::append(std::string_view text) {
  for (const char character : text) {
    bytes.push_back(static_cast<std::uint8_t>(character));
  }
  return *this;
}

ByteWriter& ByteWriter::zeros(std::size_t count) {
  bytes.resize(bytes.size() + count);
  return *this;
}

IpAddress v4(std::uint8_t a, std::uint8_t b, std::uint8_t c, std::uint8_t d) {
  const std::array<std::uint8_t, 4> bytes{a, b, c, d};
  return IpAddress::from_v4(bytes);
}

IpAddress v6(const std::array<std::uint16_t, 8>& groups) {
  ByteWriter writer;
  for (const std::uint16_t group : groups) {
    writer.u16(group);
  }
  return IpAddress::from_v6(writer.bytes);
}

Bytes ip_packet(const IpAddress& source, const IpAddress& destination, std::uint8_t protocol, ByteView payload,
                const IpOptions& options) {
  ByteWriter writer;
  if (source.is_v6()) {
    writer.u32(0x60000000).u16(payload.size()).u8(protocol).u8(options.hop_limit);
    return writer.append(address_bytes(source)).append(address_bytes(destination)).append(payload).bytes;
  }
  const std::size_t header_length = 20 + options.header_options.size();
  writer.u8(0x40 + header_length / 4).u8(0).u16(header_length + payload.size()).u16(options.identification);
  writer.u16(options.fragment_field).u8(options.hop_limit).u8(protocol).u16(0);
  writer.append(address_bytes(source)).append(address_bytes(destination)).append(options.header_options);
  store_u16(writer.bytes, 10, internet_checksum(writer.bytes));
  return writer.append(payload).bytes;
}

Bytes tcp_segment(const Endpoint& source, const Endpoint& destination, const TcpHeader& header, ByteView payload) {
  Bytes options = header.options;
  options.resize((options.size() + 3) / 4 * 4);
  ByteWriter writer;
  writer.u16(source.port).u16(destination.port).u32(header.sequence).u32(header.acknowledgement);
  writer.u8((20 + options.size()) / 4 * 16).u8(header.flags).u16(header.window).u32(0);
  writer.append(options).append(payload);
  store_u16(writer.bytes, 16, internet_checksum(pseudo_header(source, destination, 6, writer.bytes.size()), writer.bytes));
  return writer.bytes;
}

Bytes udp_datagram(const Endpoint& source, const Endpoint& destination, ByteView payload) {
  ByteWriter writer;
  writer.u16(source.port).u16(destination.port).u16(payload.size() + 8).u16(0).append(payload);
  const std::uint16_t checksum =
      internet_checksum(pseudo_header(source, destination, 17, writer.bytes.size()), writer.bytes);
  store_u16(writer.bytes, 6, checksum == 0 ? 0xffff : checksum);
  return writer.bytes;
}

Bytes icmp_message(std::uint8_t type, std::uint8_t code, ByteView rest) {
  ByteWriter writer;
  writer.u8(type).u8(code).u16(0).append(rest);
  store_u16(writer.bytes, 2, internet_checksum(writer.bytes));
  return writer.bytes;
}

Bytes ethernet_frame(ByteView ip, const std::vector<std::uint16_t>& vlans) {
  ByteWriter writer;
  writer.append(Bytes{0x02, 0x00, 0x5e, 0x10, 0x00, 0x01}).append(Bytes{0x02, 0x00, 0x5e, 0x10, 0x00, 0x02});
  for (std::size_t i = 0; i < vlans.size(); ++i) {
    writer.u16(i + 1 < vlans.size() ? 0x88a8 : 0x8100).u16(vlans[i]);
  }
  writer.u16(ip[0] / 16 == 6 ? 0x86dd : 0x0800).append(ip);
  if (writer.bytes.size() < 60) {
    writer.zeros(60 - writer.bytes.size());
  }
  return writer.bytes;
}

Bytes tcp_frame(const Endpoint& source, const Endpoint& destination, const TcpHeader& header, ByteView payload) {
  return ethernet_frame(
      ip_packet(source.address, destination.address, 6, tcp_segment(source, destination, header, payload)));
}

Bytes udp_frame(const Endpoint& source, const Endpoint& destination, ByteView payload) {
  return ethernet_frame(
      ip_packet(source.address, destination.address, 17, udp_datagram(source, destination, payload)));
}

Bytes dns_name(std::string_view name) {
  ByteWriter writer;
  while (!name.empty()) {
    const std::size_t end = std::min(name.find('.'), name.size());
    writer.u8(end).append(name.substr(0, end));
    name.remove_prefix(std::min(end + 1, name.size()));
  }
  return writer.u8(0).bytes;
}

Bytes dns_query(std::uint16_t id, std::string_view name, std::uint16_t type) {
  ByteWriter writer;
  writer.u16(id).u16(0x0100).u16(1).u16(0).u16(0).u16(0);
  return writer.append(dns_name(name)).u16(type).u16(1).bytes;
}

Bytes dns_response(std::uint16_t id, std::string_view name, std::uint16_t type, std::uint8_t code,
                   const std::vector<DnsAnswer>& answers) {
  ByteWriter writer;
  writer.u16(id).u16(0x8180 | code).u16(1).u16(answers.size()).u16(0).u16(0);
  writer.append(dns_name(name)).u16(type).u16(1);
  for (const DnsAnswer& answer : answers) {
    writer.u16(0xc00c).u16(answer.type).u16(1).u32(answer.ttl).u16(answer.data.size()).append(answer.data);
  }
  return writer.bytes;
}

Bytes dns_text(std::string_view text) {
  ByteWriter writer;
  while (!text.empty()) {
    const std::size_t length = std::min<std::size_t>(text.size(), 255);
    writer.u8(length).append(text.substr(0, length));
    text.remove_prefix(length);
  }
  return writer.bytes;
}

Bytes client_hello(const HelloOptions& options) {
  const Bytes extensions = hello_extensions(options);
  ByteWriter body;
  body.u16(0x0303);
  for (std::size_t i = 0; i < 32; ++i) {
    body.u8(i * 7 + 3);
  }
  body.u8(0).u16(6).u16(0x1301).u16(0x1302).u16(0xc02f).u8(1).u8(0);
  body.u16(extensions.size()).append(extensions);
  const Bytes handshake = ByteWriter().u8(1).u24(body.bytes.size()).append(body.bytes).bytes;
  ByteWriter records;
  for (std::size_t offset = 0; offset < handshake.size(); offset += options.record_size) {
    const ByteView part = ByteView(handshake).subspan(offset, std::min(options.record_size, handshake.size() - offset));
    records.u8(22).u16(0x0301).u16(part.size()).append(part);
  }
  return records.bytes;
}

}
