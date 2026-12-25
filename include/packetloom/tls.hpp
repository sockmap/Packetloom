#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "packetloom/byte_reader.hpp"

namespace packetloom {

struct TlsClientHello {
  std::string server_name;
  std::vector<std::string> application_protocols;
  std::uint16_t highest_version = 0;
  std::uint16_t cipher_suite_count = 0;
  bool encrypted_client_hello = false;
};

enum class TlsParseState { need_more, not_client_hello, complete };

struct TlsParseResult {
  TlsParseState state = TlsParseState::need_more;
  TlsClientHello hello;
};

TlsParseResult parse_client_hello(ByteView stream);
std::string tls_version_name(std::uint16_t version);

}
