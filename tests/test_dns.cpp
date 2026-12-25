#include "harness.hpp"
#include "packetloom/dns.hpp"
#include "packets.hpp"

using namespace packetloom;
using namespace packetloom::synth;

namespace {

Bytes message_with_name(const Bytes& name) {
  return ByteWriter().u16(1).u16(0x0100).u16(1).u16(0).u16(0).u16(0).append(name).u16(1).u16(1).bytes;
}

}

TEST("dns/query and response") {
  const auto query = parse_dns(dns_query(4660, "www.Example.com", 1));
  CHECK(query.has_value());
  CHECK(!query->response);
  CHECK_EQUAL(query->id, std::uint16_t{4660});
  CHECK_EQUAL(query->questions[0].name, "www.Example.com");
  const auto response = parse_dns(dns_response(4660, "www.example.com", 1, 3, {{1, {192, 0, 2, 7}, 60}}));
  CHECK(response->response);
  CHECK_EQUAL(int{response->response_code}, 3);
  CHECK_EQUAL(response->answers[0].name, "www.example.com");
  CHECK_EQUAL(response->answers[0].data, "192.0.2.7");
  CHECK_EQUAL(response->answers[0].ttl, 60u);
  CHECK(!response->malformed);
}

TEST("dns/record data formats") {
  const Bytes alias = dns_name("target.example.org");
  Bytes exchange = ByteWriter().u16(10).append(dns_name("mx.example.org")).bytes;
  Bytes service = ByteWriter().u16(1).u16(2).u16(5060).append(dns_name("sip.example.org")).bytes;
  const auto response = parse_dns(dns_response(
      1, "a.example", 255, 0,
      {{5, alias}, {15, exchange}, {33, service}, {16, dns_text("v=spf1 -all")}, {28, Bytes(16, 0)}, {99, Bytes(7, 0)}}));
  CHECK(!response->malformed);
  CHECK_EQUAL(response->answers[0].data, "target.example.org");
  CHECK_EQUAL(response->answers[1].data, "10 mx.example.org");
  CHECK_EQUAL(response->answers[2].data, "1 2 5060 sip.example.org");
  CHECK_EQUAL(response->answers[3].data, "v=spf1\\032-all");
  CHECK_EQUAL(response->answers[4].data, "::");
  CHECK_EQUAL(response->answers[5].data, "7 bytes");
}

TEST("dns/names are escaped") {
  const Bytes name = ByteWriter().u8(4).append(Bytes{'a', '.', 0, 0xff}).u8(1).append("\\").u8(0).bytes;
  CHECK_EQUAL(parse_dns(message_with_name(name))->questions[0].name, "a\\.\\000\\255.\\\\");
  CHECK_EQUAL(parse_dns(message_with_name({0}))->questions[0].name, ".");
}

TEST("dns/compression loops and forward pointers are refused") {
  CHECK(!parse_dns(message_with_name({0xc0, 12})).has_value());
  CHECK(!parse_dns(message_with_name({0xc0, 14, 0xc0, 12})).has_value());
  CHECK(!parse_dns(message_with_name({1, 'a', 0xc0, 12})).has_value());
  CHECK(!parse_dns(message_with_name({0xc0, 200})).has_value());
  CHECK(!parse_dns(message_with_name({0x40, 0})).has_value());
}

TEST("dns/names longer than 255 bytes are refused") {
  ByteWriter name;
  for (int i = 0; i < 4; ++i) {
    name.u8(63).append(Bytes(63, 'a'));
  }
  name.u8(0);
  CHECK(!parse_dns(message_with_name(name.bytes)).has_value());
  ByteWriter longest;
  for (int i = 0; i < 3; ++i) {
    longest.u8(63).append(Bytes(63, 'a'));
  }
  longest.u8(61).append(Bytes(61, 'a')).u8(0);
  CHECK_EQUAL(longest.bytes.size(), std::size_t{255});
  CHECK(parse_dns(message_with_name(longest.bytes)).has_value());
}

TEST("dns/truncated messages keep what was readable") {
  const Bytes whole = dns_response(1, "www.example.com", 1, 0, {{1, {192, 0, 2, 7}}, {1, {192, 0, 2, 8}}});
  for (std::size_t length = 0; length < whole.size(); ++length) {
    const auto message = parse_dns(Bytes(whole.begin(), whole.begin() + static_cast<std::ptrdiff_t>(length)));
    CHECK(length >= 33 || !message.has_value());
    CHECK(!message || message->malformed);
  }
  CHECK_EQUAL(parse_dns(ByteView(whole).first(whole.size() - 1))->answers.size(), std::size_t{1});
}

TEST("dns/lying record counts stay bounded") {
  Bytes message = dns_query(1, "a.example", 1);
  message[4] = message[5] = message[6] = message[7] = 0xff;
  const auto parsed = parse_dns(message);
  CHECK(parsed.has_value());
  CHECK(parsed->malformed);
  CHECK(parsed->questions.size() <= 16);
}
