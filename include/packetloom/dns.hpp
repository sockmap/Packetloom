#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "packetloom/byte_reader.hpp"

namespace packetloom {

struct DnsQuestion {
  std::string name;
  std::uint16_t type = 0;
};

struct DnsRecord {
  std::string name;
  std::uint16_t type = 0;
  std::uint32_t ttl = 0;
  std::string data;
};

struct DnsMessage {
  std::uint16_t id = 0;
  bool response = false;
  bool truncated = false;
  std::uint8_t opcode = 0;
  std::uint8_t response_code = 0;
  std::vector<DnsQuestion> questions;
  std::vector<DnsRecord> answers;
  std::uint16_t answer_count = 0;
  bool malformed = false;
};

inline constexpr std::uint16_t dns_type_null = 10;
inline constexpr std::uint16_t dns_type_txt = 16;

std::optional<DnsMessage> parse_dns(ByteView message);
std::string dns_type_name(std::uint16_t type);
std::string dns_response_code_name(std::uint8_t code);

}
