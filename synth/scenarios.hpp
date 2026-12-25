#pragma once

#include <cstdint>
#include <string>

#include "capture_writer.hpp"
#include "random.hpp"

namespace packetloom::synth {

inline constexpr std::int64_t second = 1'000'000'000;
inline constexpr std::int64_t millisecond = 1'000'000;
inline constexpr std::int64_t default_start = 1'767'225'600 * second;

class TcpSession {
 public:
  TcpSession(Packets& packets, Endpoint client, Endpoint server, std::int64_t start_ns, std::uint32_t client_sequence,
             std::uint32_t server_sequence);

  TcpSession& handshake();
  TcpSession& client_sends(const Bytes& data);
  TcpSession& server_sends(const Bytes& data);
  TcpSession& close();
  TcpSession& wait(std::int64_t duration_ns);

  [[nodiscard]] std::uint32_t client_sequence() const { return client_sequence_; }
  [[nodiscard]] std::uint32_t server_sequence() const { return server_sequence_; }
  [[nodiscard]] std::int64_t now() const { return now_; }

 private:
  void send(bool from_client, std::uint8_t flags, ByteView payload);
  void send_data(bool from_client, const Bytes& data);

  Packets& packets_;
  Endpoint client_;
  Endpoint server_;
  std::int64_t now_;
  std::uint32_t client_sequence_;
  std::uint32_t server_sequence_;
};

void add_dns_lookup(Packets& packets, const Endpoint& client, const Endpoint& server, std::int64_t time_ns,
                    std::uint16_t id, const std::string& name, const IpAddress& answer);
void add_https_visit(Packets& packets, const Endpoint& client, const Endpoint& server, std::int64_t time_ns,
                     const std::string& name, std::size_t download, Random& random);

Packets browsing(Random random, std::int64_t start_ns, std::size_t visits);
Packets port_scan(std::int64_t start_ns, std::uint16_t first_port, std::size_t ports);
Packets host_sweep(std::int64_t start_ns, std::uint16_t port, std::size_t hosts);
Packets syn_flood(Random random, std::int64_t start_ns, std::size_t syns);
Packets dns_tunnel(Random random, std::int64_t start_ns, std::size_t queries);
Packets beacon(Random random, std::int64_t start_ns, std::size_t contacts, std::int64_t interval_ns,
               double jitter);
Packets overlapping_stream(std::int64_t start_ns);
Packets assorted_protocols(std::int64_t start_ns);
Packets incident_day();

}
