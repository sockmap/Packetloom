#include <array>
#include <format>
#include <map>
#include <set>

#include "detect_common.hpp"
#include "packetloom/detectors.hpp"
#include "packetloom/text.hpp"

namespace packetloom {
namespace {

constexpr std::array<std::string_view, 24> shared_suffixes = {
    "co.uk",  "org.uk", "ac.uk",  "gov.uk", "com.au", "net.au", "org.au", "co.nz",
    "co.jp",  "ne.jp",  "or.jp",  "com.br", "com.cn", "com.tr", "com.mx", "com.ar",
    "co.in",  "co.kr",  "co.za",  "com.sg", "com.hk", "com.tw", "co.il",  "com.ua"};

struct TunnelGroup {
  std::set<std::string> subdomains;
  std::vector<std::uint64_t> flow_ids;
  std::size_t queries = 0;
  std::size_t bulk_records = 0;
  std::size_t failures = 0;
  std::uint64_t response_bytes = 0;
  std::int64_t first_ns = 0;
  std::int64_t last_ns = 0;
};

std::vector<std::size_t> label_starts(std::string_view name) {
  std::vector<std::size_t> starts{0};
  for (std::size_t i = 0; i < name.size(); ++i) {
    if (name[i] == '\\') {
      ++i;
    } else if (name[i] == '.' && i + 1 < name.size()) {
      starts.push_back(i + 1);
    }
  }
  return starts;
}

bool is_bulk_record(std::uint16_t type) {
  return type == dns_type_txt || type == dns_type_null;
}

void add_query(TunnelGroup& group, const DnsTransaction& transaction, std::string subdomain) {
  const std::int64_t time = transaction.query_ns.value_or(transaction.response_ns.value_or(0));
  group.first_ns = group.queries == 0 ? time : std::min(group.first_ns, time);
  group.last_ns = group.queries == 0 ? time : std::max(group.last_ns, time);
  ++group.queries;
  group.bulk_records += is_bulk_record(transaction.type) ? 1u : 0u;
  group.failures += transaction.response_code != 0 ? 1u : 0u;
  group.response_bytes += transaction.response_bytes;
  group.subdomains.insert(std::move(subdomain));
  if (group.flow_ids.empty() || group.flow_ids.back() != transaction.flow_id) {
    group.flow_ids.push_back(transaction.flow_id);
  }
}

std::vector<std::string> longest_names(const TunnelGroup& group, const std::string& domain) {
  constexpr std::size_t max_samples = 5;
  std::vector<std::string> names(group.subdomains.begin(), group.subdomains.end());
  std::stable_sort(names.begin(), names.end(),
                   [](const std::string& left, const std::string& right) { return left.size() > right.size(); });
  names.resize(std::min(names.size(), max_samples));
  for (std::string& name : names) {
    name += "." + domain;
  }
  return names;
}

}

std::string registered_domain(std::string_view name) {
  const std::vector<std::size_t> starts = label_starts(name);
  if (starts.size() <= 2) {
    return std::string(name);
  }
  const std::string_view last_two = name.substr(starts[starts.size() - 2]);
  const bool shared = std::find(shared_suffixes.begin(), shared_suffixes.end(), last_two) != shared_suffixes.end();
  return std::string(shared ? name.substr(starts[starts.size() - 3]) : last_two);
}

std::vector<Finding> detect_dns_tunnels(const std::vector<DnsTransaction>& dns, const DetectorOptions& options) {
  std::map<std::pair<IpAddress, std::string>, TunnelGroup> groups;
  for (const DnsTransaction& transaction : dns) {
    const std::string name = lowercase(transaction.name);
    const std::string domain = registered_domain(name);
    if (name.size() <= domain.size() || domain == "in-addr.arpa" || domain == "ip6.arpa") {
      continue;
    }
    add_query(groups[{transaction.client, domain}], transaction, name.substr(0, name.size() - domain.size() - 1));
  }
  std::vector<Finding> findings;
  for (const auto& [key, group] : groups) {
    double length = 0.0;
    double entropy = 0.0;
    for (const std::string& subdomain : group.subdomains) {
      length += static_cast<double>(subdomain.size());
      entropy += shannon_entropy(subdomain);
    }
    const auto names = static_cast<double>(group.subdomains.size());
    const double upstream = length;
    length /= names;
    entropy /= names;
    const double bulk_share = detail::share(group.bulk_records, group.queries);
    const bool dense = entropy >= options.tunnel_min_entropy;
    const bool bulky = bulk_share >= options.tunnel_min_record_share;
    if (group.subdomains.size() < options.tunnel_min_names || length < options.tunnel_min_length ||
        (!dense && !bulky)) {
      continue;
    }
    Finding finding;
    finding.kind = FindingKind::dns_tunnel;
    finding.severity = dense && bulky ? Severity::high : Severity::medium;
    finding.title = "DNS tunnelling signs";
    finding.source = key.first.to_string();
    finding.target = key.second;
    finding.summary = std::format("{} looked up {} different names under {} averaging {:.0f} characters",
                                  finding.source, group.subdomains.size(), key.second, length);
    finding.first_ns = group.first_ns;
    finding.last_ns = group.last_ns;
    finding.evidence = {
        {"distinct_names", names, static_cast<double>(options.tunnel_min_names), ""},
        {"mean_name_length", length, options.tunnel_min_length, "chars"},
        {"mean_entropy", entropy, options.tunnel_min_entropy, "bits/char"},
        {"txt_or_null_share", bulk_share, options.tunnel_min_record_share, "ratio"},
        {"queries", static_cast<double>(group.queries), std::nullopt, ""},
        {"failed_queries", static_cast<double>(group.failures), std::nullopt, ""},
        {"name_bytes_sent", upstream, std::nullopt, "bytes"},
        {"response_bytes", static_cast<double>(group.response_bytes), std::nullopt, "bytes"},
    };
    finding.samples = longest_names(group, key.second);
    detail::attach_flows(finding, group.flow_ids);
    findings.push_back(std::move(finding));
  }
  return findings;
}

}
