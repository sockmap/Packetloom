#include "harness.hpp"
#include "packetloom/tls.hpp"
#include "packets.hpp"

using namespace packetloom;
using namespace packetloom::synth;

namespace {

HelloOptions sample_options() {
  HelloOptions options;
  options.server_name = "www.example.com";
  options.alpn = {"h2", "http/1.1"};
  return options;
}

void check_sample(const TlsParseResult& result) {
  CHECK(result.state == TlsParseState::complete);
  CHECK_EQUAL(result.hello.server_name, "www.example.com");
  CHECK_EQUAL(result.hello.application_protocols.size(), std::size_t{2});
  CHECK_EQUAL(result.hello.application_protocols[1], "http/1.1");
  CHECK_EQUAL(tls_version_name(result.hello.highest_version), "TLS 1.3");
  CHECK_EQUAL(result.hello.cipher_suite_count, std::uint16_t{3});
}

}

TEST("tls/client hello fields") {
  check_sample(parse_client_hello(client_hello(sample_options())));
  HelloOptions old;
  old.tls13 = false;
  const TlsParseResult plain = parse_client_hello(client_hello(old));
  CHECK_EQUAL(plain.hello.server_name, "");
  CHECK_EQUAL(tls_version_name(plain.hello.highest_version), "TLS 1.2");
}

TEST("tls/hello split over many records") {
  HelloOptions options = sample_options();
  for (const std::size_t size : {1, 3, 5, 100}) {
    options.record_size = size;
    check_sample(parse_client_hello(client_hello(options)));
  }
  options.padding = 40000;
  options.record_size = 16384;
  check_sample(parse_client_hello(client_hello(options)));
}

TEST("tls/every prefix asks for more") {
  const Bytes hello = client_hello(sample_options());
  for (std::size_t length = 0; length < hello.size(); ++length) {
    const Bytes prefix(hello.begin(), hello.begin() + static_cast<std::ptrdiff_t>(length));
    CHECK(parse_client_hello(prefix).state == TlsParseState::need_more);
  }
}

TEST("tls/other traffic is refused") {
  CHECK(parse_client_hello(ByteWriter().append("GET / HTTP/1.1\r\n").bytes).state == TlsParseState::not_client_hello);
  CHECK(parse_client_hello(Bytes{22, 3, 1, 0, 0}).state == TlsParseState::not_client_hello);
  CHECK(parse_client_hello(Bytes{22, 3, 1, 0, 1, 2}).state == TlsParseState::not_client_hello);
  CHECK(parse_client_hello(Bytes{22, 3, 1, 0xff, 0xff}).state == TlsParseState::not_client_hello);
  CHECK(parse_client_hello(Bytes{22, 3, 1, 0, 4, 1, 0xff, 0, 0}).state == TlsParseState::not_client_hello);
}

TEST("tls/lying inner lengths are refused") {
  const Bytes hello = client_hello(sample_options());
  std::size_t complete = 0;
  for (std::size_t i = 9; i < hello.size(); ++i) {
    Bytes changed = hello;
    changed[i] = 0xff;
    complete += parse_client_hello(changed).state == TlsParseState::complete ? 1u : 0u;
  }
  CHECK(complete > 0);
  CHECK(complete < hello.size() - 9);
}
