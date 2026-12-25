#include "packetloom/flow.hpp"

#include <algorithm>
#include <format>
#include <random>
#include <tuple>

#include "packetloom/text.hpp"

namespace packetloom {
namespace {

constexpr std::int64_t datagram_idle_ns = 120'000'000'000;
constexpr std::int64_t activity_quiet_ns = 2'000'000'000;
constexpr std::size_t tls_inspection_limit = 80 * 1024;
constexpr std::uint16_t dns_port = 53;
constexpr std::uint16_t multicast_dns_port = 5353;

std::uint64_t mix(std::uint64_t value) noexcept {
  value ^= value >> 30;
  value *= 0xbf58476d1ce4e5b9ULL;
  value ^= value >> 27;
  value *= 0x94d049bb133111ebULL;
  return value ^ (value >> 31);
}

std::uint64_t hash_address(std::uint64_t hash, const IpAddress& address) noexcept {
  std::uint64_t word = 0;
  for (std::size_t i = 0; i < address.bytes().size(); ++i) {
    word = (word << 8) | address.bytes()[i];
    if (i % 8 == 7) {
      hash = mix(hash ^ word);
      word = 0;
    }
  }
  return mix(hash + (address.is_v6() ? 1u : 0u));
}

FlowKey make_key(const IpAddress& source, std::uint16_t source_port, const IpAddress& destination,
                 std::uint16_t destination_port, Transport transport, std::uint8_t protocol) {
  const bool ordered = std::tie(source, source_port) <= std::tie(destination, destination_port);
  FlowKey key;
  key.low = ordered ? source : destination;
  key.high = ordered ? destination : source;
  key.low_port = ordered ? source_port : destination_port;
  key.high_port = ordered ? destination_port : source_port;
  key.transport = transport;
  key.protocol = protocol;
  return key;
}

bool is_dns_port(std::uint16_t port) {
  return port == dns_port || port == multicast_dns_port;
}

bool looks_like_server_port(std::uint16_t candidate, std::uint16_t other) {
  return candidate < 1024 && other >= 1024;
}

bool sender_is_client(const DecodedPacket& packet) {
  if (packet.transport == Transport::tcp) {
    if (packet.tcp.has(tcp_flag::syn)) {
      return !packet.tcp.has(tcp_flag::ack);
    }
    if (!packet.tcp.has(tcp_flag::ack) && !packet.tcp.has(tcp_flag::rst)) {
      return true;
    }
  }
  return !looks_like_server_port(packet.source_port, packet.destination_port);
}

bool closed_by_both(const Flow& flow) {
  return (flow.client.flags_seen & flow.server.flags_seen & tcp_flag::fin) != 0;
}

bool finished(const Flow& flow) {
  return closed_by_both(flow) || flow.state == FlowState::reset || flow.state == FlowState::refused;
}

void note_client_activity(Flow& flow, std::int64_t time_ns) {
  if (flow.client_activity_ns.empty() || time_ns - flow.last_client_activity_ns >= activity_quiet_ns) {
    flow.client_activity_ns.push_back(time_ns);
  }
  flow.last_client_activity_ns = time_ns;
}

FlowState next_state(const Flow& flow, bool from_client, const TcpFields& tcp) {
  if (finished(flow)) {
    return closed_by_both(flow) && flow.state != FlowState::reset ? FlowState::closed : flow.state;
  }
  if (tcp.has(tcp_flag::rst)) {
    const bool refused = flow.state == FlowState::unanswered && !from_client;
    return refused ? FlowState::refused : FlowState::reset;
  }
  if (flow.state == FlowState::unanswered && !from_client && tcp.has(tcp_flag::syn | tcp_flag::ack)) {
    return FlowState::half_open;
  }
  if (flow.state == FlowState::half_open && from_client && tcp.has(tcp_flag::ack)) {
    return FlowState::established;
  }
  return flow.state;
}

}

struct FlowTracker::TcpDirection {
  StreamAssembler assembler;
  std::vector<std::uint8_t> buffer;
  std::size_t next_inspection_size = 1;
  bool inspecting = true;
};

struct FlowTracker::TcpConversation {
  std::optional<std::uint32_t> client_initial_sequence;
  TcpDirection client;
  TcpDirection server;
};

class FlowTracker::DirectionSink : public StreamSink {
 public:
  DirectionSink(FlowTracker& tracker, std::uint64_t flow_id, bool from_client, TcpDirection& direction)
      : tracker_(tracker), flow_id_(flow_id), from_client_(from_client), direction_(direction) {}

  void on_data(ByteView data) override {
    if (tracker_.observer_ != nullptr) {
      tracker_.observer_->on_stream_data(flow_id_, from_client_, data);
    }
    tracker_.consume_stream(flow_id_, from_client_, direction_, data);
  }

  void on_gap(std::uint64_t missing_bytes) override {
    if (tracker_.observer_ != nullptr) {
      tracker_.observer_->on_stream_gap(flow_id_, from_client_, missing_bytes);
    }
    tracker_.stop_inspecting(flow_id_, direction_);
  }

 private:
  FlowTracker& tracker_;
  std::uint64_t flow_id_;
  bool from_client_;
  TcpDirection& direction_;
};

std::size_t FlowKeyHash::operator()(const FlowKey& key) const noexcept {
  std::uint64_t hash = hash_address(seed, key.low);
  hash = hash_address(hash, key.high);
  const std::uint64_t tail = (std::uint64_t{key.low_port} << 32) | (std::uint64_t{key.high_port} << 16) |
                             (std::uint64_t{key.protocol} << 8) | static_cast<std::uint64_t>(key.transport);
  return static_cast<std::size_t>(mix(hash ^ tail));
}

FlowTracker::FlowTracker(std::size_t max_flows, StreamObserver* observer)
    : max_flows_(max_flows), observer_(observer), active_(16, FlowKeyHash{std::random_device{}()}) {}

FlowTracker::~FlowTracker() = default;

std::optional<std::uint64_t> FlowTracker::add(const CapturedPacket& captured, const DecodedPacket& packet) {
  if (packet.transport == Transport::none) {
    return std::nullopt;
  }
  if (packet.icmp.quoted) {
    mark_rejected(*packet.icmp.quoted);
  }
  const FlowKey key = make_key(packet.source, packet.source_port, packet.destination, packet.destination_port,
                               packet.transport, packet.ip_protocol);
  Flow* found = find_or_create(captured, packet, key);
  if (found == nullptr) {
    ++untracked_packets_;
    return std::nullopt;
  }
  Flow& flow = *found;
  current_time_ns_ = captured.timestamp_ns;
  const bool from_client = packet.source == flow.client.address && packet.source_port == flow.client.port;
  FlowSide& side = from_client ? flow.client : flow.server;
  ++side.packets;
  side.bytes += captured.original_length;
  side.payload_bytes += packet.payload_wire_length;
  flow.first_ns = std::min(flow.first_ns, captured.timestamp_ns);
  flow.last_ns = std::max(flow.last_ns, captured.timestamp_ns);
  const bool keep_alive = packet.transport == Transport::tcp && packet.payload_wire_length <= 1;
  if (from_client && !keep_alive) {
    note_client_activity(flow, captured.timestamp_ns);
  }
  if (packet.transport == Transport::tcp) {
    update_tcp(flow, from_client, captured, packet);
  } else if (packet.transport == Transport::udp &&
             (is_dns_port(flow.server.port) || is_dns_port(flow.client.port))) {
    record_dns(flow, from_client, packet.payload, captured.timestamp_ns);
  }
  return flow.id;
}

Flow* FlowTracker::find_or_create(const CapturedPacket& captured, const DecodedPacket& packet, const FlowKey& key) {
  const auto existing = active_.find(key);
  if (existing != active_.end() && !starts_new_flow(flows[existing->second], captured, packet)) {
    return &flows[existing->second];
  }
  if (flows.size() >= max_flows_) {
    return nullptr;
  }
  Flow& flow = create_flow(captured, packet);
  active_[key] = flow.id;
  return &flow;
}

bool FlowTracker::starts_new_flow(const Flow& flow, const CapturedPacket& captured,
                                  const DecodedPacket& packet) const {
  if (flow.transport != Transport::tcp) {
    return captured.timestamp_ns - flow.last_ns > datagram_idle_ns;
  }
  if (!packet.tcp.has(tcp_flag::syn) || packet.tcp.has(tcp_flag::ack)) {
    return false;
  }
  const std::optional<std::uint32_t>& known = conversations_[flow.id]->client_initial_sequence;
  const bool from_client = packet.source == flow.client.address && packet.source_port == flow.client.port;
  if (known && from_client && *known == packet.tcp.sequence) {
    return false;
  }
  return finished(flow) || !flow.handshake_seen;
}

Flow& FlowTracker::create_flow(const CapturedPacket& captured, const DecodedPacket& packet) {
  Flow flow;
  flow.id = flows.size();
  flow.transport = packet.transport;
  flow.first_ns = captured.timestamp_ns;
  flow.last_ns = captured.timestamp_ns;
  const bool forward = sender_is_client(packet);
  flow.client.address = forward ? packet.source : packet.destination;
  flow.client.port = forward ? packet.source_port : packet.destination_port;
  flow.server.address = forward ? packet.destination : packet.source;
  flow.server.port = forward ? packet.destination_port : packet.source_port;
  if (packet.transport == Transport::tcp) {
    flow.opening_flags = packet.tcp.flags;
    flow.state = packet.tcp.has(tcp_flag::syn) ? FlowState::unanswered : FlowState::midstream;
    conversations_.push_back(std::make_unique<TcpConversation>());
  } else {
    conversations_.push_back(nullptr);
  }
  flows.push_back(std::move(flow));
  return flows.back();
}

void FlowTracker::update_tcp(Flow& flow, bool from_client, const CapturedPacket& captured,
                             const DecodedPacket& packet) {
  TcpConversation& conversation = *conversations_[flow.id];
  FlowSide& side = from_client ? flow.client : flow.server;
  if (from_client && packet.tcp.has(tcp_flag::syn) && !packet.tcp.has(tcp_flag::ack)) {
    if (!conversation.client_initial_sequence) {
      conversation.client_initial_sequence = packet.tcp.sequence;
    }
    syn_events.push_back({captured.timestamp_ns, flow.id});
    note_client_activity(flow, captured.timestamp_ns);
  }
  flow.state = next_state(flow, from_client, packet.tcp);
  flow.handshake_seen = flow.handshake_seen || flow.state == FlowState::established;
  side.flags_seen |= packet.tcp.flags;
  if (closed_by_both(flow) && flow.state != FlowState::reset) {
    flow.state = FlowState::closed;
  }
  if (!packet.tcp.has(tcp_flag::rst)) {
    feed_stream(flow, from_client, packet);
  }
}

void FlowTracker::feed_stream(Flow& flow, bool from_client, const DecodedPacket& packet) {
  TcpConversation& conversation = *conversations_[flow.id];
  TcpDirection& direction = from_client ? conversation.client : conversation.server;
  std::uint32_t sequence = packet.tcp.sequence;
  if (packet.tcp.has(tcp_flag::syn)) {
    ++sequence;
    direction.assembler.start(sequence);
  }
  DirectionSink sink(*this, flow.id, from_client, direction);
  direction.assembler.add(sequence, packet.payload, packet.payload_wire_length, sink);
}

void FlowTracker::consume_stream(std::uint64_t flow_id, bool from_client, TcpDirection& direction, ByteView data) {
  if (!direction.inspecting) {
    return;
  }
  const bool carries_dns = flows[flow_id].server.port == dns_port;
  if (!carries_dns && !from_client) {
    direction.inspecting = false;
    return;
  }
  direction.buffer.insert(direction.buffer.end(), data.begin(), data.end());
  if (carries_dns) {
    consume_dns_stream(flow_id, direction, from_client);
  } else if (direction.buffer.size() >= direction.next_inspection_size) {
    consume_tls_stream(flow_id, direction);
  }
  if (!direction.inspecting) {
    direction.buffer = {};
  }
}

void FlowTracker::consume_dns_stream(std::uint64_t flow_id, TcpDirection& direction, bool from_client) {
  ByteReader reader(direction.buffer);
  std::size_t consumed = 0;
  while (true) {
    const ByteView message = reader.bytes(reader.u16());
    if (!reader.ok()) {
      break;
    }
    record_dns(flows[flow_id], from_client, message, current_time_ns_);
    consumed = reader.position();
  }
  direction.buffer.erase(direction.buffer.begin(), direction.buffer.begin() + static_cast<std::ptrdiff_t>(consumed));
}

void FlowTracker::consume_tls_stream(std::uint64_t flow_id, TcpDirection& direction) {
  TlsParseResult result = parse_client_hello(direction.buffer);
  if (result.state == TlsParseState::need_more) {
    direction.inspecting = direction.buffer.size() < tls_inspection_limit;
    direction.next_inspection_size = direction.buffer.size() + direction.buffer.size() / 4 + 1;
    return;
  }
  direction.inspecting = false;
  if (result.state == TlsParseState::complete) {
    flows[flow_id].application = Application::tls;
    flows[flow_id].tls = std::move(result.hello);
  }
}

void FlowTracker::stop_inspecting(std::uint64_t flow_id, TcpDirection& direction) {
  if (direction.inspecting && !direction.buffer.empty() && flows[flow_id].server.port != dns_port) {
    consume_tls_stream(flow_id, direction);
  }
  direction.inspecting = false;
  direction.buffer = {};
}

void FlowTracker::record_dns(Flow& flow, bool from_client, ByteView message, std::int64_t time_ns) {
  std::optional<DnsMessage> parsed = parse_dns(message);
  if (!parsed) {
    return;
  }
  flow.application = Application::dns;
  if (parsed->questions.empty()) {
    return;
  }
  const DnsQuestion& question = parsed->questions.front();
  const std::string key =
      std::format("{}/{}/{}/{}", flow.id, parsed->id, question.type, lowercase(question.name));
  const auto pending = pending_dns_.find(key);
  if (parsed->response && pending != pending_dns_.end()) {
    DnsTransaction& transaction = dns[pending->second];
    transaction.response_ns = time_ns;
    transaction.response_code = parsed->response_code;
    transaction.response_bytes = static_cast<std::uint32_t>(message.size());
    transaction.answers = std::move(parsed->answers);
    pending_dns_.erase(pending);
    return;
  }
  if (!parsed->response && pending != pending_dns_.end()) {
    return;
  }
  const bool client_role = from_client != parsed->response;
  DnsTransaction transaction;
  transaction.flow_id = flow.id;
  transaction.transport = flow.transport;
  transaction.client = client_role ? flow.client.address : flow.server.address;
  transaction.server = client_role ? flow.server.address : flow.client.address;
  transaction.id = parsed->id;
  transaction.name = question.name;
  transaction.type = question.type;
  if (parsed->response) {
    transaction.response_ns = time_ns;
    transaction.response_code = parsed->response_code;
    transaction.response_bytes = static_cast<std::uint32_t>(message.size());
    transaction.answers = std::move(parsed->answers);
  } else {
    transaction.query_ns = time_ns;
    pending_dns_[key] = dns.size();
  }
  dns.push_back(std::move(transaction));
}

void FlowTracker::mark_rejected(const QuotedPacket& quoted) {
  const std::uint8_t protocol = quoted.transport == Transport::tcp ? 6 : 17;
  const auto found = active_.find(make_key(quoted.source, quoted.source_port, quoted.destination,
                                           quoted.destination_port, quoted.transport, protocol));
  if (found != active_.end()) {
    flows[found->second].rejected_by_icmp = true;
  }
}

void FlowTracker::finish() {
  for (Flow& flow : flows) {
    TcpConversation* conversation = conversations_[flow.id].get();
    if (conversation == nullptr) {
      continue;
    }
    DirectionSink client_sink(*this, flow.id, true, conversation->client);
    conversation->client.assembler.finish(client_sink);
    stop_inspecting(flow.id, conversation->client);
    flow.client.stream = conversation->client.assembler.stats();
    DirectionSink server_sink(*this, flow.id, false, conversation->server);
    conversation->server.assembler.finish(server_sink);
    flow.server.stream = conversation->server.assembler.stats();
    conversations_[flow.id].reset();
  }
}

const char* flow_state_name(FlowState state) noexcept {
  switch (state) {
    case FlowState::unanswered:
      return "unanswered";
    case FlowState::half_open:
      return "half_open";
    case FlowState::refused:
      return "refused";
    case FlowState::established:
      return "established";
    case FlowState::closed:
      return "closed";
    case FlowState::reset:
      return "reset";
    case FlowState::midstream:
      return "midstream";
    default:
      return "datagram";
  }
}

const char* application_name(Application application) noexcept {
  switch (application) {
    case Application::dns:
      return "dns";
    case Application::tls:
      return "tls";
    default:
      return "";
  }
}

}
