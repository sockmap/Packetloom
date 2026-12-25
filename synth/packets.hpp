#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "packetloom/address.hpp"

namespace packetloom::synth {

using Bytes = std::vector<std::uint8_t>;

class ByteWriter {
 public:
  ByteWriter& u8(std::uint64_t value) { return integer(value, 1); }
  ByteWriter& u16(std::uint64_t value) { return integer(value, 2); }
  ByteWriter& u24(std::uint64_t value) { return integer(value, 3); }
  ByteWriter& u32(std::uint64_t value) { return integer(value, 4); }
  ByteWriter& u64(std::uint64_t value) { return integer(value, 8); }
  ByteWriter& append(ByteView view);
  ByteWriter& append(std::string_view text);
  ByteWriter& zeros(std::size_t count);

  explicit ByteWriter(Endian endian = Endian::big) : endian_(endian) {}

  Bytes bytes;

 private:
  ByteWriter& integer(std::uint64_t value, std::size_t width);

  Endian endian_;
};

struct Endpoint {
  IpAddress address;
  std::uint16_t port = 0;
};

struct TcpHeader {
  std::uint32_t sequence = 0;
  std::uint32_t acknowledgement = 0;
  std::uint8_t flags = 0;
  std::uint16_t window = 64240;
  Bytes options;
};

struct IpOptions {
  std::uint8_t hop_limit = 64;
  std::uint16_t identification = 0;
  std::uint16_t fragment_field = 0x4000;
  Bytes header_options;
};

IpAddress v4(std::uint8_t a, std::uint8_t b, std::uint8_t c, std::uint8_t d);
IpAddress v6(const std::array<std::uint16_t, 8>& groups);

Bytes ip_packet(const IpAddress& source, const IpAddress& destination, std::uint8_t protocol, ByteView payload,
                const IpOptions& options = {});
Bytes tcp_segment(const Endpoint& source, const Endpoint& destination, const TcpHeader& header, ByteView payload);
Bytes udp_datagram(const Endpoint& source, const Endpoint& destination, ByteView payload);
Bytes icmp_message(std::uint8_t type, std::uint8_t code, ByteView rest);

Bytes ethernet_frame(ByteView ip, const std::vector<std::uint16_t>& vlans = {});
Bytes tcp_frame(const Endpoint& source, const Endpoint& destination, const TcpHeader& header, ByteView payload = {});
Bytes udp_frame(const Endpoint& source, const Endpoint& destination, ByteView payload);

struct DnsAnswer {
  std::uint16_t type = 1;
  Bytes data;
  std::uint32_t ttl = 300;
};

Bytes dns_name(std::string_view name);
Bytes dns_query(std::uint16_t id, std::string_view name, std::uint16_t type);
Bytes dns_response(std::uint16_t id, std::string_view name, std::uint16_t type, std::uint8_t code,
                   const std::vector<DnsAnswer>& answers);
Bytes dns_text(std::string_view text);

struct HelloOptions {
  std::string server_name;
  std::vector<std::string> alpn;
  bool tls13 = true;
  std::size_t padding = 0;
  std::size_t record_size = 16384;
};

Bytes client_hello(const HelloOptions& options);

}
