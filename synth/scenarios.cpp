#include "scenarios.hpp"

#include <algorithm>
#include <array>

#include "packetloom/decode.hpp"

namespace packetloom::synth {
namespace {

constexpr std::size_t segment_size = 1400;
constexpr std::string_view base32_alphabet = "abcdefghijklmnopqrstuvwxyz234567";

const Endpoint resolver{v4(10, 20, 0, 2), 53};

void append(Packets& target, const Packets& source) {
  target.insert(target.end(), source.begin(), source.end());
}

struct Site {
  const char* name;
  IpAddress address;
};

std::array<Site, 6> sites() {
  return {{{"www.example.com", v4(198, 51, 100, 10)},
           {"docs.example.org", v4(198, 51, 100, 24)},
           {"cdn.example.net", v4(203, 0, 113, 8)},
           {"mail.example.com", v4(198, 51, 100, 11)},
           {"packages.example.org", v4(203, 0, 113, 77)},
           {"calendar.example.net", v4(203, 0, 113, 40)}}};
}

}

TcpSession::TcpSession(Packets& packets, Endpoint client, Endpoint server, std::int64_t start_ns,
                       std::uint32_t client_sequence, std::uint32_t server_sequence)
    : packets_(packets),
      client_(client),
      server_(server),
      now_(start_ns),
      client_sequence_(client_sequence),
      server_sequence_(server_sequence) {}

void TcpSession::send(bool from_client, std::uint8_t flags, ByteView payload) {
  std::uint32_t& own = from_client ? client_sequence_ : server_sequence_;
  TcpHeader header;
  header.sequence = own;
  header.acknowledgement = (flags & tcp_flag::ack) != 0 ? (from_client ? server_sequence_ : client_sequence_) : 0;
  header.flags = flags;
  packets_.push_back({now_, tcp_frame(from_client ? client_ : server_, from_client ? server_ : client_, header, payload)});
  own += static_cast<std::uint32_t>(payload.size());
  own += (flags & (tcp_flag::syn | tcp_flag::fin)) != 0 ? 1u : 0u;
  now_ += millisecond;
}

void TcpSession::send_data(bool from_client, const Bytes& data) {
  for (std::size_t offset = 0; offset < data.size(); offset += segment_size) {
    const std::size_t length = std::min(segment_size, data.size() - offset);
    send(from_client, tcp_flag::ack | tcp_flag::psh, ByteView(data).subspan(offset, length));
  }
  send(!from_client, tcp_flag::ack, {});
}

TcpSession& TcpSession::handshake() {
  send(true, tcp_flag::syn, {});
  send(false, tcp_flag::syn | tcp_flag::ack, {});
  send(true, tcp_flag::ack, {});
  return *this;
}

TcpSession& TcpSession::client_sends(const Bytes& data) {
  send_data(true, data);
  return *this;
}

TcpSession& TcpSession::server_sends(const Bytes& data) {
  send_data(false, data);
  return *this;
}

TcpSession& TcpSession::close() {
  send(true, tcp_flag::fin | tcp_flag::ack, {});
  send(false, tcp_flag::fin | tcp_flag::ack, {});
  send(true, tcp_flag::ack, {});
  return *this;
}

TcpSession& TcpSession::wait(std::int64_t duration_ns) {
  now_ += duration_ns;
  return *this;
}

void add_dns_lookup(Packets& packets, const Endpoint& client, const Endpoint& server, std::int64_t time_ns,
                    std::uint16_t id, const std::string& name, const IpAddress& answer) {
  packets.push_back({time_ns, udp_frame(client, server, dns_query(id, name, 1))});
  const Bytes address(answer.bytes().begin(), answer.bytes().begin() + 4);
  packets.push_back({time_ns + 9 * millisecond, udp_frame(server, client, dns_response(id, name, 1, 0, {{1, address}}))});
}

void add_https_visit(Packets& packets, const Endpoint& client, const Endpoint& server, std::int64_t time_ns,
                     const std::string& name, std::size_t download, Random& random) {
  HelloOptions hello;
  hello.server_name = name;
  hello.alpn = {"h2", "http/1.1"};
  const auto client_sequence = static_cast<std::uint32_t>(random.next());
  const auto server_sequence = static_cast<std::uint32_t>(random.next());
  TcpSession session(packets, client, server, time_ns, client_sequence, server_sequence);
  Bytes response = random.bytes(download);
  response[0] = 0x16;
  session.handshake().client_sends(client_hello(hello)).server_sends(response).close();
}

Packets browsing(Random random, std::int64_t start_ns, std::size_t visits) {
  Packets packets;
  std::int64_t now = start_ns;
  const auto places = sites();
  for (std::size_t i = 0; i < visits; ++i) {
    const Site& site = places[random.below(places.size())];
    const auto host = static_cast<std::uint8_t>(random.between(30, 36));
    const auto port = static_cast<std::uint16_t>(random.between(49152, 65000));
    const IpAddress client = v4(10, 20, 0, host);
    add_dns_lookup(packets, {client, port}, resolver, now, static_cast<std::uint16_t>(random.next()), site.name,
                   site.address);
    const auto download = static_cast<std::size_t>(random.between(2'000, 60'000));
    add_https_visit(packets, {client, port}, {site.address, 443}, now + 15 * millisecond, site.name, download, random);
    now += random.between(200, 14'000) * millisecond;
  }
  sort_by_time(packets);
  return packets;
}

Packets port_scan(std::int64_t start_ns, std::uint16_t first_port, std::size_t ports) {
  Packets packets;
  const IpAddress scanner = v4(10, 20, 0, 66);
  const IpAddress target = v4(10, 20, 0, 5);
  for (std::size_t i = 0; i < ports; ++i) {
    const auto port = static_cast<std::uint16_t>(first_port + i);
    const Endpoint source{scanner, 40001};
    const Endpoint destination{target, port};
    const std::int64_t time = start_ns + static_cast<std::int64_t>(i) * 25 * millisecond;
    const auto sequence = static_cast<std::uint32_t>(7000 + i);
    packets.push_back({time, tcp_frame(source, destination, {sequence, 0, tcp_flag::syn, 1024, {}})});
    const bool open = port == 22 || port == 80 || port == 443;
    const std::uint8_t reply = open ? tcp_flag::syn | tcp_flag::ack : tcp_flag::rst | tcp_flag::ack;
    packets.push_back({time + millisecond, tcp_frame(destination, source, {open ? 900u : 0u, sequence + 1, reply, 0, {}})});
    if (open) {
      packets.push_back({time + 2 * millisecond, tcp_frame(source, destination, {sequence + 1, 0, tcp_flag::rst, 0, {}})});
    }
  }
  return packets;
}

Packets host_sweep(std::int64_t start_ns, std::uint16_t port, std::size_t hosts) {
  Packets packets;
  const Endpoint source{v4(10, 20, 0, 66), 40002};
  for (std::size_t i = 0; i < hosts; ++i) {
    const Endpoint destination{v4(10, 21, static_cast<std::uint8_t>(i / 250), static_cast<std::uint8_t>(i % 250 + 1)), port};
    const std::int64_t time = start_ns + static_cast<std::int64_t>(i) * 40 * millisecond;
    packets.push_back({time, tcp_frame(source, destination, {500, 0, tcp_flag::syn, 1024, {}})});
  }
  return packets;
}

Packets syn_flood(Random random, std::int64_t start_ns, std::size_t syns) {
  Packets packets;
  const Endpoint server{v4(10, 20, 0, 5), 443};
  for (std::size_t i = 0; i < syns; ++i) {
    const auto third = static_cast<std::uint8_t>(random.below(2) + 18);
    const Endpoint source{v4(198, third, static_cast<std::uint8_t>(random.below(256)),
                             static_cast<std::uint8_t>(random.below(256))),
                          static_cast<std::uint16_t>(random.between(1024, 65535))};
    const std::int64_t time = start_ns + static_cast<std::int64_t>(i) * 2 * millisecond;
    const auto sequence = static_cast<std::uint32_t>(random.next());
    packets.push_back({time, tcp_frame(source, server, {sequence, 0, tcp_flag::syn, 512, {}})});
    if (i % 4 == 0) {
      const std::uint8_t flags = tcp_flag::syn | tcp_flag::ack;
      packets.push_back({time + millisecond / 2, tcp_frame(server, source, {77, sequence + 1, flags, 64240, {}})});
    }
  }
  return packets;
}

Packets dns_tunnel(Random random, std::int64_t start_ns, std::size_t queries) {
  Packets packets;
  const Endpoint client{v4(10, 20, 0, 34), 53124};
  std::int64_t now = start_ns;
  for (std::size_t i = 0; i < queries; ++i) {
    const std::string name = random.text(48, base32_alphabet) + "." + random.text(20, base32_alphabet) + ".t.relay-lab.example";
    const auto id = static_cast<std::uint16_t>(i + 1);
    packets.push_back({now, udp_frame(client, resolver, dns_query(id, name, 16))});
    const Bytes answer = dns_text(random.text(180, base32_alphabet));
    packets.push_back({now + 20 * millisecond, udp_frame(resolver, client, dns_response(id, name, 16, 0, {{16, answer, 0}}))});
    now += random.between(100, 900) * millisecond;
  }
  return packets;
}

Packets beacon(Random random, std::int64_t start_ns, std::size_t contacts, std::int64_t interval_ns, double jitter) {
  Packets packets;
  const Endpoint server{v4(203, 0, 113, 200), 8443};
  std::int64_t now = start_ns;
  for (std::size_t i = 0; i < contacts; ++i) {
    const Endpoint client{v4(10, 20, 0, 33), static_cast<std::uint16_t>(50000 + i)};
    HelloOptions hello;
    hello.server_name = "status.example.net";
    TcpSession session(packets, client, server, now, static_cast<std::uint32_t>(random.next()),
                       static_cast<std::uint32_t>(random.next()));
    session.handshake().client_sends(client_hello(hello)).server_sends(random.bytes(310)).close();
    const auto spread = static_cast<std::int64_t>(static_cast<double>(interval_ns) * jitter);
    now += interval_ns + random.between(-spread, spread);
  }
  return packets;
}

Packets overlapping_stream(std::int64_t start_ns) {
  Packets packets;
  const Endpoint client{v4(10, 20, 0, 31), 51515};
  const Endpoint server{v4(10, 20, 0, 5), 8080};
  TcpSession session(packets, client, server, start_ns, 0xfffffff0, 9000);
  session.handshake();
  const std::uint32_t base = session.client_sequence();
  const auto segment = [&](std::uint32_t offset, std::string_view text, std::int64_t delay) {
    const Bytes data = ByteWriter().append(text).bytes;
    const TcpHeader header{base + offset, session.server_sequence(), tcp_flag::ack | tcp_flag::psh, 64240, {}};
    packets.push_back({session.now() + delay * millisecond, tcp_frame(client, server, header, data)});
  };
  segment(21, "the second half", 1);
  segment(0, "hello from the ", 2);
  segment(15, "loom, ", 3);
  segment(11, "the WIRE! the s", 4);
  segment(0, "hello from the ", 5);
  return packets;
}

Packets assorted_protocols(std::int64_t start_ns) {
  Packets packets;
  const IpAddress left = v6({0x2001, 0xdb8, 0, 1, 0, 0, 0, 0x10});
  const IpAddress right = v6({0x2001, 0xdb8, 0, 2, 0, 0, 0, 0x53});
  const Endpoint client{v4(10, 20, 0, 30), 5000};
  const Endpoint server{v4(10, 20, 0, 5), 5001};
  std::int64_t now = start_ns;
  const auto add = [&](Bytes data) {
    packets.push_back({now, std::move(data)});
    now += 10 * millisecond;
  };
  add(udp_frame({left, 40000}, {right, 53}, dns_query(9, "ipv6.example.org", 28)));
  add(udp_frame({right, 53}, {left, 40000},
                dns_response(9, "ipv6.example.org", 28, 0, {{28, Bytes(left.bytes().begin(), left.bytes().end())}})));
  add(tcp_frame({left, 40100}, {right, 443}, {1, 0, tcp_flag::syn, 65535, {2, 4, 5, 160, 1, 3, 3, 8}}));
  add(ethernet_frame(ip_packet(client.address, server.address, 17, udp_datagram(client, server, Bytes(40, 7))), {100}));
  add(ethernet_frame(ip_packet(client.address, server.address, 17, udp_datagram(client, server, Bytes(41, 8))), {30, 200}));
  add(ethernet_frame(ip_packet(client.address, server.address, 1, icmp_message(8, 0, Bytes{0, 1, 0, 1, 9, 9}))));
  const Bytes quoted = ip_packet(client.address, server.address, 17, udp_datagram(client, server, Bytes(4, 1)));
  add(ethernet_frame(ip_packet(server.address, client.address, 1,
                               icmp_message(3, 3, ByteWriter().u32(0).append(ByteView(quoted).first(28)).bytes))));
  IpOptions first_fragment;
  first_fragment.fragment_field = 0x2000;
  add(ethernet_frame(ip_packet(client.address, server.address, 17, udp_datagram(client, server, Bytes(64, 3)), first_fragment)));
  IpOptions later_fragment;
  later_fragment.fragment_field = 9;
  add(ethernet_frame(ip_packet(client.address, server.address, 17, Bytes(32, 4), later_fragment)));
  IpOptions with_options;
  with_options.header_options = {1, 1, 1, 0};
  add(ethernet_frame(ip_packet(client.address, server.address, 17, udp_datagram(client, server, Bytes(12, 5)), with_options)));
  ByteWriter extended;
  extended.u8(60).u8(0).zeros(6).u8(17).u8(1).zeros(14);
  extended.append(udp_datagram({left, 7000}, {right, 7001}, Bytes(16, 6)));
  add(ethernet_frame(ip_packet(left, right, 0, extended.bytes)));
  add(ethernet_frame(ip_packet(client.address, server.address, 47, Bytes(24, 0))));
  ByteWriter arp;
  arp.append(Bytes(6, 0xff)).append(Bytes{2, 0, 0x5e, 0x10, 0, 2}).u16(0x0806).u16(1).u16(0x0800).u8(6).u8(4).u16(1);
  arp.append(Bytes{2, 0, 0x5e, 0x10, 0, 2}).append(Bytes{10, 20, 0, 30}).zeros(6).append(Bytes{10, 20, 0, 5}).zeros(18);
  add(arp.bytes);
  const Bytes query = dns_query(77, "tcp.example.org", 1);
  const Bytes reply = dns_response(77, "tcp.example.org", 1, 0, {{1, {192, 0, 2, 9}}});
  TcpSession lookup(packets, client, {resolver.address, 53}, now, 100, 200);
  lookup.handshake().client_sends(ByteWriter().u16(query.size()).append(query).bytes);
  lookup.server_sends(ByteWriter().u16(reply.size()).append(reply).bytes).close();
  return packets;
}

Packets incident_day() {
  const std::int64_t start = default_start + 9 * 3600 * second;
  Packets packets = browsing(Random(11), start, 180);
  append(packets, assorted_protocols(start + 30 * second));
  append(packets, beacon(Random(12), start + 45 * second, 19, 60 * second, 0.04));
  append(packets, port_scan(start + 300 * second, 1, 1024));
  append(packets, host_sweep(start + 420 * second, 445, 120));
  append(packets, dns_tunnel(Random(13), start + 540 * second, 160));
  append(packets, syn_flood(Random(14), start + 840 * second, 4000));
  append(packets, overlapping_stream(start + 960 * second));
  sort_by_time(packets);
  return packets;
}

}
