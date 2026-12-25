#include "packetloom/tls.hpp"

#include <algorithm>
#include <format>

#include "packetloom/text.hpp"

namespace packetloom {
namespace {

constexpr std::uint8_t handshake_record = 22;
constexpr std::uint8_t client_hello_message = 1;
constexpr std::size_t max_record_length = 16384 + 256;
constexpr std::size_t max_hello_length = 65536;
constexpr std::size_t max_protocols = 16;

constexpr std::uint16_t extension_server_name = 0;
constexpr std::uint16_t extension_alpn = 16;
constexpr std::uint16_t extension_supported_versions = 43;
constexpr std::uint16_t extension_encrypted_client_hello = 0xfe0d;

struct HandshakeBytes {
  TlsParseState state = TlsParseState::need_more;
  std::vector<std::uint8_t> body;
};

bool is_reserved_grease(std::uint16_t value) {
  return (value & 0x0f0f) == 0x0a0a && (value >> 8) == (value & 0xff);
}

std::size_t declared_hello_length(const std::vector<std::uint8_t>& handshake) {
  ByteReader reader(handshake);
  reader.skip(1);
  return std::size_t{reader.u24()} + 4;
}

HandshakeBytes collect_handshake(ByteView stream) {
  HandshakeBytes result;
  std::vector<std::uint8_t> handshake;
  ByteReader reader(stream);
  while (reader.remaining() > 0) {
    ByteReader header = reader;
    if (header.u8() != handshake_record || (header.remaining() > 0 && header.u8() != 3)) {
      result.state = TlsParseState::not_client_hello;
      return result;
    }
    header.skip(1);
    const std::size_t length = header.u16();
    if (!header.ok()) {
      return result;
    }
    if (length == 0 || length > max_record_length) {
      result.state = TlsParseState::not_client_hello;
      return result;
    }
    const ByteView fragment = header.rest().first(std::min(length, header.remaining()));
    handshake.insert(handshake.end(), fragment.begin(), fragment.end());
    if (!handshake.empty() && handshake.front() != client_hello_message) {
      result.state = TlsParseState::not_client_hello;
      return result;
    }
    if (handshake.size() >= 4) {
      const std::size_t expected = declared_hello_length(handshake);
      if (expected > max_hello_length) {
        result.state = TlsParseState::not_client_hello;
        return result;
      }
      if (handshake.size() >= expected) {
        result.state = TlsParseState::complete;
        result.body.assign(handshake.begin() + 4, handshake.begin() + static_cast<std::ptrdiff_t>(expected));
        return result;
      }
    }
    header.skip(fragment.size());
    reader = header;
  }
  return result;
}

void read_server_name(ByteView data, TlsClientHello& hello) {
  ByteReader reader(data);
  ByteReader names(reader.bytes(reader.u16()));
  while (names.ok() && names.remaining() > 0) {
    const std::uint8_t kind = names.u8();
    const ByteView name = names.bytes(names.u16());
    if (names.ok() && kind == 0) {
      hello.server_name = escape_label(name, false);
      return;
    }
  }
}

void read_application_protocols(ByteView data, TlsClientHello& hello) {
  ByteReader reader(data);
  ByteReader protocols(reader.bytes(reader.u16()));
  while (protocols.ok() && protocols.remaining() > 0 && hello.application_protocols.size() < max_protocols) {
    const ByteView name = protocols.bytes(protocols.u8());
    if (protocols.ok()) {
      hello.application_protocols.push_back(escape_label(name, false));
    }
  }
}

void read_supported_versions(ByteView data, TlsClientHello& hello) {
  ByteReader reader(data);
  ByteReader versions(reader.bytes(reader.u8()));
  while (versions.remaining() >= 2) {
    const std::uint16_t version = versions.u16();
    if (!is_reserved_grease(version)) {
      hello.highest_version = std::max(hello.highest_version, version);
    }
  }
}

void read_extension(std::uint16_t type, ByteView data, TlsClientHello& hello) {
  switch (type) {
    case extension_server_name:
      read_server_name(data, hello);
      break;
    case extension_alpn:
      read_application_protocols(data, hello);
      break;
    case extension_supported_versions:
      read_supported_versions(data, hello);
      break;
    case extension_encrypted_client_hello:
      hello.encrypted_client_hello = true;
      break;
    default:
      break;
  }
}

bool read_hello_body(ByteView body, TlsClientHello& hello) {
  ByteReader reader(body);
  hello.highest_version = reader.u16();
  reader.skip(32);
  reader.skip(reader.u8());
  const std::uint16_t cipher_bytes = reader.u16();
  hello.cipher_suite_count = cipher_bytes / 2;
  reader.skip(cipher_bytes);
  reader.skip(reader.u8());
  if (!reader.ok() || cipher_bytes == 0 || cipher_bytes % 2 != 0) {
    return false;
  }
  if (reader.remaining() == 0) {
    return true;
  }
  ByteReader extensions(reader.bytes(reader.u16()));
  if (!reader.ok()) {
    return false;
  }
  while (extensions.remaining() > 0) {
    const std::uint16_t type = extensions.u16();
    const ByteView data = extensions.bytes(extensions.u16());
    if (!extensions.ok()) {
      return false;
    }
    read_extension(type, data, hello);
  }
  return true;
}

}

TlsParseResult parse_client_hello(ByteView stream) {
  const HandshakeBytes handshake = collect_handshake(stream);
  TlsParseResult result;
  result.state = handshake.state;
  if (result.state == TlsParseState::complete && !read_hello_body(handshake.body, result.hello)) {
    result.state = TlsParseState::not_client_hello;
  }
  return result;
}

std::string tls_version_name(std::uint16_t version) {
  switch (version) {
    case 0x0300: return "SSL 3.0";
    case 0x0301: return "TLS 1.0";
    case 0x0302: return "TLS 1.1";
    case 0x0303: return "TLS 1.2";
    case 0x0304: return "TLS 1.3";
    default: return std::format("0x{:04x}", version);
  }
}

}
