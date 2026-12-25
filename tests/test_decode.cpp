#include "harness.hpp"
#include "packetloom/decode.hpp"
#include "packets.hpp"

using namespace packetloom;
using namespace packetloom::synth;

namespace {

const Endpoint client{v4(192, 0, 2, 1), 50000};
const Endpoint server{v4(192, 0, 2, 2), 443};
const Endpoint client6{v6({0x2001, 0xdb8, 0, 0, 0, 0, 0, 1}), 50000};
const Endpoint server6{v6({0xfe80, 0, 0, 1, 0, 0, 0, 2}), 443};

}

TEST("decode/byte reader never moves past the end") {
  const Bytes data{1, 2, 3};
  ByteReader reader(data);
  CHECK_EQUAL(reader.u16(), std::uint16_t{0x0102});
  CHECK_EQUAL(reader.u16(), std::uint16_t{0});
  CHECK(!reader.ok());
  CHECK_EQUAL(reader.position(), std::size_t{2});
  CHECK_EQUAL(reader.u8(), std::uint8_t{0});
  ByteReader little(data, Endian::little);
  CHECK_EQUAL(little.u24(), 0x030201u);
  ByteReader seeker(data);
  seeker.seek(4);
  CHECK(!seeker.ok());
}

TEST("decode/address text") {
  CHECK_EQUAL(client.address.to_string(), "192.0.2.1");
  CHECK_EQUAL(client6.address.to_string(), "2001:db8::1");
  CHECK_EQUAL(server6.address.to_string(), "fe80:0:0:1::2");
  CHECK_EQUAL(v6({0, 0, 0, 0, 0, 0, 0, 0}).to_string(), "::");
  CHECK_EQUAL(v6({0, 0, 0, 0, 0, 0, 0, 1}).to_string(), "::1");
  CHECK_EQUAL(v6({1, 0, 0, 0, 0, 0, 0, 0}).to_string(), "1::");
  CHECK_EQUAL(v6({1, 0, 2, 3, 4, 5, 6, 7}).to_string(), "1:0:2:3:4:5:6:7");
  CHECK_EQUAL(v6({0, 0, 0, 0, 0, 0xffff, 0xc000, 0x0201}).to_string(), "::ffff:192.0.2.1");
  CHECK_EQUAL(format_endpoint(client6.address, 80), "[2001:db8::1]:80");
}

TEST("decode/tcp over ipv4 with options and padding") {
  const Bytes frame = tcp_frame(client, server, {100, 200, tcp_flag::psh | tcp_flag::ack, 1000, {2, 4, 5, 180}}, Bytes{1, 2});
  const DecodedPacket packet = decode_packet(1, frame);
  CHECK(packet.problem == DecodeProblem::none);
  CHECK(packet.transport == Transport::tcp);
  CHECK_EQUAL(packet.source.to_string(), "192.0.2.1");
  CHECK_EQUAL(packet.destination_port, std::uint16_t{443});
  CHECK_EQUAL(packet.tcp.sequence, 100u);
  CHECK_EQUAL(packet.tcp.acknowledgement, 200u);
  CHECK_EQUAL(packet.payload.size(), std::size_t{2});
  CHECK_EQUAL(packet.payload_wire_length, 2u);
  CHECK(packet.header_checksum_valid);
  CHECK_EQUAL(packet.ethernet->source.to_string(), "02:00:5e:10:00:02");
}

TEST("decode/bad ipv4 header checksum is noticed") {
  Bytes frame = tcp_frame(client, server, {});
  frame[14 + 8] ^= 1;
  CHECK(!decode_packet(1, frame).header_checksum_valid);
}

TEST("decode/udp over ipv6 behind extension headers") {
  ByteWriter chain;
  chain.u8(43).u8(0).zeros(6).u8(60).u8(1).zeros(14).u8(51).u8(0).zeros(6);
  chain.u8(17).u8(4).zeros(22).append(udp_datagram(client6, server6, Bytes(5, 9)));
  const Bytes ip = ip_packet(client6.address, server6.address, 0, chain.bytes);
  const DecodedPacket packet = decode_packet(101, ip);
  CHECK(packet.problem == DecodeProblem::none);
  CHECK(packet.transport == Transport::udp);
  CHECK_EQUAL(packet.ip_protocol, std::uint8_t{17});
  CHECK_EQUAL(packet.payload.size(), std::size_t{5});
}

TEST("decode/ipv6 fragments") {
  const Bytes datagram = udp_datagram(client6, server6, Bytes(5, 9));
  const Bytes first = ByteWriter().u8(17).u8(0).u16(1).u32(7).append(datagram).bytes;
  const DecodedPacket opening = decode_packet(101, ip_packet(client6.address, server6.address, 44, first));
  CHECK(opening.fragment && !opening.later_fragment);
  CHECK(opening.transport == Transport::udp);
  const Bytes later = ByteWriter().u8(17).u8(0).u16(16).u32(7).append(datagram).bytes;
  const DecodedPacket rest = decode_packet(101, ip_packet(client6.address, server6.address, 44, later));
  CHECK(rest.later_fragment);
  CHECK(rest.transport == Transport::none);
}

TEST("decode/stacked vlan tags") {
  const Bytes ip = ip_packet(client.address, server.address, 17, udp_datagram(client, server, Bytes(3, 1)));
  const DecodedPacket packet = decode_packet(1, ethernet_frame(ip, {30, 200}));
  CHECK_EQUAL(int{packet.vlan_count}, 2);
  CHECK_EQUAL(packet.vlan_ids[0], std::uint16_t{30});
  CHECK_EQUAL(packet.vlan_ids[1], std::uint16_t{200});
  CHECK(packet.transport == Transport::udp);
  const DecodedPacket deep = decode_packet(1, ethernet_frame(ip, {1, 2, 3, 4, 5, 6}));
  CHECK_EQUAL(int{deep.vlan_count}, 4);
  CHECK(!deep.has_ip);
}

TEST("decode/other link types") {
  const Bytes ip = ip_packet(client.address, server.address, 17, udp_datagram(client, server, Bytes(3, 1)));
  const Bytes cooked = ByteWriter().zeros(14).u16(0x0800).append(ip).bytes;
  const Bytes cooked_v2 = ByteWriter().u16(0x0800).zeros(18).append(ip).bytes;
  const Bytes loopback = ByteWriter().u32(0x02000000).append(ip).bytes;
  CHECK(decode_packet(113, cooked).transport == Transport::udp);
  CHECK(decode_packet(276, cooked_v2).transport == Transport::udp);
  CHECK(decode_packet(0, loopback).transport == Transport::udp);
  CHECK(decode_packet(228, ip).transport == Transport::udp);
  CHECK(decode_packet(147, ip).problem == DecodeProblem::unsupported_link);
}

TEST("decode/icmp errors quote the original packet") {
  const Bytes original = ip_packet(client.address, server.address, 17, udp_datagram(client, server, Bytes(4, 1)));
  const Bytes rest = ByteWriter().u32(0).append(original).bytes;
  const Bytes ip = ip_packet(server.address, client.address, 1, icmp_message(3, 3, rest));
  const DecodedPacket packet = decode_packet(101, ip);
  CHECK(packet.transport == Transport::icmp);
  CHECK(packet.icmp.quoted.has_value());
  CHECK_EQUAL(packet.icmp.quoted->destination_port, std::uint16_t{443});
  const Bytes original6 = ip_packet(client6.address, server6.address, 17, udp_datagram(client6, server6, Bytes(4, 1)));
  const Bytes rest6 = ByteWriter().u32(0).append(original6).bytes;
  const DecodedPacket packet6 = decode_packet(101, ip_packet(server6.address, client6.address, 58, icmp_message(1, 4, rest6)));
  CHECK_EQUAL(packet6.icmp.quoted->source_port, std::uint16_t{50000});
}

TEST("decode/invalid headers are classified") {
  Bytes short_header = ip_packet(client.address, server.address, 6, Bytes(20, 0));
  short_header[0] = 0x44;
  CHECK(decode_packet(101, short_header).problem == DecodeProblem::invalid_network);
  const Bytes zero_offset = ip_packet(client.address, server.address, 6, Bytes(20, 0));
  CHECK(decode_packet(101, zero_offset).problem == DecodeProblem::invalid_transport);
  Bytes long_udp = udp_datagram(client, server, Bytes(4, 0));
  long_udp[4] = 0xff;
  CHECK(decode_packet(101, ip_packet(client.address, server.address, 17, long_udp)).problem == DecodeProblem::invalid_transport);
  CHECK(decode_packet(101, {}).problem == DecodeProblem::truncated_link);
  CHECK(decode_packet(101, Bytes{0x90}).problem == DecodeProblem::invalid_network);
}

TEST("decode/snapped packet reports the wire length") {
  const Bytes frame = tcp_frame(client, server, {1, 0, tcp_flag::ack, 1, {}}, Bytes(500, 1));
  const DecodedPacket packet = decode_packet(1, ByteView(frame).first(100));
  CHECK(packet.transport == Transport::tcp);
  CHECK_EQUAL(packet.payload.size(), std::size_t{46});
  CHECK_EQUAL(packet.payload_wire_length, 500u);
}

TEST("decode/every truncation of every layer is safe") {
  ByteWriter chain;
  chain.u8(17).u8(1).zeros(14).append(udp_datagram(client6, server6, Bytes(5, 9)));
  const std::vector<Bytes> frames = {
      tcp_frame(client, server, {1, 2, tcp_flag::ack, 3, {1, 1, 1, 0}}, Bytes(9, 1)),
      udp_frame(client6, server6, Bytes(9, 1)),
      ethernet_frame(ip_packet(client6.address, server6.address, 0, chain.bytes), {7, 8}),
  };
  for (const Bytes& frame : frames) {
    for (std::size_t length = 0; length < frame.size(); ++length) {
      const Bytes exact(frame.begin(), frame.begin() + static_cast<std::ptrdiff_t>(length));
      const DecodedPacket packet = decode_packet(1, exact);
      CHECK(packet.payload.size() <= packet.payload_wire_length);
      CHECK(length >= 14 || packet.problem == DecodeProblem::truncated_link);
    }
  }
}
