#pragma once

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include "packetloom/capture.hpp"
#include "packetloom/decode.hpp"
#include "packetloom/dns.hpp"
#include "packetloom/reassembly.hpp"
#include "packetloom/tls.hpp"

namespace packetloom {

enum class FlowState : std::uint8_t {
  datagram,
  unanswered,
  half_open,
  refused,
  established,
  closed,
  reset,
  midstream,
};

enum class Application : std::uint8_t { unknown, dns, tls };

struct FlowSide {
  IpAddress address;
  std::uint16_t port = 0;
  std::uint64_t packets = 0;
  std::uint64_t bytes = 0;
  std::uint64_t payload_bytes = 0;
  std::uint8_t flags_seen = 0;
  ReassemblyStats stream;
};

struct Flow {
  std::uint64_t id = 0;
  Transport transport = Transport::none;
  FlowState state = FlowState::datagram;
  Application application = Application::unknown;
  FlowSide client;
  FlowSide server;
  std::int64_t first_ns = 0;
  std::int64_t last_ns = 0;
  std::uint8_t opening_flags = 0;
  bool handshake_seen = false;
  bool rejected_by_icmp = false;
  std::optional<TlsClientHello> tls;
  std::vector<std::int64_t> client_activity_ns;
  std::int64_t last_client_activity_ns = 0;
};

struct DnsTransaction {
  std::uint64_t flow_id = 0;
  Transport transport = Transport::udp;
  IpAddress client;
  IpAddress server;
  std::uint16_t id = 0;
  std::string name;
  std::uint16_t type = 0;
  std::optional<std::int64_t> query_ns;
  std::optional<std::int64_t> response_ns;
  std::uint8_t response_code = 0;
  std::uint32_t response_bytes = 0;
  std::vector<DnsRecord> answers;
};

struct SynEvent {
  std::int64_t time_ns = 0;
  std::uint64_t flow_id = 0;
};

class StreamObserver {
 public:
  virtual ~StreamObserver() = default;
  virtual void on_stream_data(std::uint64_t flow_id, bool from_client, ByteView data) = 0;
  virtual void on_stream_gap(std::uint64_t flow_id, bool from_client, std::uint64_t missing_bytes) = 0;
};

struct FlowKey {
  IpAddress low;
  IpAddress high;
  std::uint16_t low_port = 0;
  std::uint16_t high_port = 0;
  Transport transport = Transport::none;
  std::uint8_t protocol = 0;

  bool operator==(const FlowKey&) const = default;
};

struct FlowKeyHash {
  std::uint64_t seed = 0;

  std::size_t operator()(const FlowKey& key) const noexcept;
};

class FlowTracker {
 public:
  explicit FlowTracker(std::size_t max_flows, StreamObserver* observer = nullptr);
  ~FlowTracker();
  FlowTracker(const FlowTracker&) = delete;
  FlowTracker& operator=(const FlowTracker&) = delete;

  std::optional<std::uint64_t> add(const CapturedPacket& captured, const DecodedPacket& packet);
  void finish();

  [[nodiscard]] std::uint64_t untracked_packets() const noexcept { return untracked_packets_; }

  std::vector<Flow> flows;
  std::vector<DnsTransaction> dns;
  std::vector<SynEvent> syn_events;

 private:
  struct TcpConversation;
  struct TcpDirection;
  class DirectionSink;

  Flow* find_or_create(const CapturedPacket& captured, const DecodedPacket& packet, const FlowKey& key);
  bool starts_new_flow(const Flow& flow, const CapturedPacket& captured, const DecodedPacket& packet) const;
  Flow& create_flow(const CapturedPacket& captured, const DecodedPacket& packet);
  void update_tcp(Flow& flow, bool from_client, const CapturedPacket& captured, const DecodedPacket& packet);
  void feed_stream(Flow& flow, bool from_client, const DecodedPacket& packet);
  void consume_stream(std::uint64_t flow_id, bool from_client, TcpDirection& direction, ByteView data);
  void consume_dns_stream(std::uint64_t flow_id, TcpDirection& direction, bool from_client);
  void consume_tls_stream(std::uint64_t flow_id, TcpDirection& direction);
  void stop_inspecting(std::uint64_t flow_id, TcpDirection& direction);
  void record_dns(Flow& flow, bool from_client, ByteView message, std::int64_t time_ns);
  void mark_rejected(const QuotedPacket& quoted);

  std::size_t max_flows_;
  StreamObserver* observer_;
  std::unordered_map<FlowKey, std::uint64_t, FlowKeyHash> active_;
  std::vector<std::unique_ptr<TcpConversation>> conversations_;
  std::unordered_map<std::string, std::size_t> pending_dns_;
  std::int64_t current_time_ns_ = 0;
  std::uint64_t untracked_packets_ = 0;
};

const char* flow_state_name(FlowState state) noexcept;
const char* application_name(Application application) noexcept;

}
