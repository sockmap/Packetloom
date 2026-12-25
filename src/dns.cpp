#include "packetloom/dns.hpp"

#include <algorithm>
#include <format>

#include "packetloom/address.hpp"
#include "packetloom/text.hpp"

namespace packetloom {
namespace {

constexpr std::size_t max_name_length = 255;
constexpr std::size_t max_questions = 16;
constexpr std::size_t max_answers = 32;
constexpr std::uint8_t highest_opcode = 6;

std::optional<std::string> read_name(ByteReader& reader, ByteView message) {
  std::string name;
  std::size_t wire_length = 1;
  std::size_t lowest_pointer = message.size();
  ByteReader cursor = reader;
  bool jumped = false;
  while (true) {
    const std::size_t label_start = cursor.position();
    const std::uint8_t length = cursor.u8();
    if (!cursor.ok()) {
      return std::nullopt;
    }
    if (length == 0) {
      break;
    }
    if ((length & 0xc0) == 0xc0) {
      const std::size_t target = (std::size_t{length & 0x3fu} << 8) | cursor.u8();
      if (!cursor.ok() || target >= label_start || target >= lowest_pointer) {
        return std::nullopt;
      }
      if (!jumped) {
        reader = cursor;
        jumped = true;
      }
      lowest_pointer = target;
      cursor.seek(target);
      continue;
    }
    if ((length & 0xc0) != 0) {
      return std::nullopt;
    }
    const ByteView label = cursor.bytes(length);
    wire_length += std::size_t{length} + 1;
    if (!cursor.ok() || wire_length > max_name_length) {
      return std::nullopt;
    }
    if (!name.empty()) {
      name += '.';
    }
    name += escape_label(label, true);
  }
  if (!jumped) {
    reader = cursor;
  }
  return name.empty() ? "." : name;
}

std::optional<std::string> read_text_data(ByteView data) {
  ByteReader reader(data);
  std::string text;
  while (reader.ok() && reader.remaining() > 0) {
    const std::uint8_t length = reader.u8();
    text += escape_label(reader.bytes(length), false);
  }
  return reader.ok() ? std::optional(text) : std::nullopt;
}

std::optional<std::string> read_name_data(ByteReader reader, ByteView message, std::string prefix) {
  const std::optional<std::string> name = read_name(reader, message);
  return name ? std::optional(prefix + *name) : std::nullopt;
}

std::optional<std::string> read_record_data(std::uint16_t type, ByteReader reader, std::size_t length,
                                            ByteView message) {
  ByteReader probe = reader;
  const ByteView data = probe.bytes(length);
  switch (type) {
    case 1:
      return length == 4 ? std::optional(IpAddress::from_v4(data).to_string()) : std::nullopt;
    case 28:
      return length == 16 ? std::optional(IpAddress::from_v6(data).to_string()) : std::nullopt;
    case 2:
    case 5:
    case 12:
      return read_name_data(reader, message, "");
    case 15: {
      const std::uint16_t preference = reader.u16();
      return read_name_data(reader, message, std::format("{} ", preference));
    }
    case 33: {
      const std::uint16_t priority = reader.u16();
      const std::uint16_t weight = reader.u16();
      const std::uint16_t port = reader.u16();
      return read_name_data(reader, message, std::format("{} {} {} ", priority, weight, port));
    }
    case dns_type_txt:
      return read_text_data(data);
    default:
      return std::format("{} bytes", length);
  }
}

bool read_questions(ByteReader& reader, ByteView message, std::uint16_t count, DnsMessage& result) {
  for (std::uint16_t i = 0; i < count; ++i) {
    std::optional<std::string> name = read_name(reader, message);
    const std::uint16_t type = reader.u16();
    reader.skip(2);
    if (!name || !reader.ok() || i >= max_questions) {
      return false;
    }
    result.questions.push_back({std::move(*name), type});
  }
  return true;
}

bool read_answers(ByteReader& reader, ByteView message, DnsMessage& result) {
  const std::size_t count = std::min<std::size_t>(result.answer_count, max_answers);
  for (std::size_t i = 0; i < count; ++i) {
    DnsRecord record;
    std::optional<std::string> name = read_name(reader, message);
    record.type = reader.u16();
    reader.skip(2);
    record.ttl = reader.u32();
    const std::uint16_t length = reader.u16();
    const ByteReader data_reader = reader;
    reader.skip(length);
    if (!name || !reader.ok()) {
      return false;
    }
    std::optional<std::string> data = read_record_data(record.type, data_reader, length, message);
    if (!data) {
      return false;
    }
    record.name = std::move(*name);
    record.data = std::move(*data);
    result.answers.push_back(std::move(record));
  }
  return true;
}

}

std::optional<DnsMessage> parse_dns(ByteView message) {
  ByteReader reader(message);
  DnsMessage result;
  result.id = reader.u16();
  const std::uint16_t flags = reader.u16();
  const std::uint16_t question_count = reader.u16();
  result.answer_count = reader.u16();
  reader.skip(4);
  result.response = (flags & 0x8000) != 0;
  result.opcode = (flags >> 11) & 0x0f;
  result.truncated = (flags & 0x0200) != 0;
  result.response_code = flags & 0x0f;
  if (!reader.ok() || result.opcode > highest_opcode) {
    return std::nullopt;
  }
  result.malformed = !read_questions(reader, message, question_count, result) || !read_answers(reader, message, result);
  if (result.malformed && result.questions.empty()) {
    return std::nullopt;
  }
  return result;
}

std::string dns_type_name(std::uint16_t type) {
  switch (type) {
    case 1: return "A";
    case 2: return "NS";
    case 5: return "CNAME";
    case 6: return "SOA";
    case dns_type_null: return "NULL";
    case 12: return "PTR";
    case 15: return "MX";
    case dns_type_txt: return "TXT";
    case 28: return "AAAA";
    case 33: return "SRV";
    case 35: return "NAPTR";
    case 41: return "OPT";
    case 43: return "DS";
    case 46: return "RRSIG";
    case 47: return "NSEC";
    case 48: return "DNSKEY";
    case 64: return "SVCB";
    case 65: return "HTTPS";
    case 252: return "AXFR";
    case 255: return "ANY";
    case 257: return "CAA";
    default: return std::format("TYPE{}", type);
  }
}

std::string dns_response_code_name(std::uint8_t code) {
  switch (code) {
    case 0: return "NOERROR";
    case 1: return "FORMERR";
    case 2: return "SERVFAIL";
    case 3: return "NXDOMAIN";
    case 4: return "NOTIMP";
    case 5: return "REFUSED";
    default: return std::format("RCODE{}", code);
  }
}

}
