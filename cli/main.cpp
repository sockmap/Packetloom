#include <algorithm>
#include <charconv>
#include <filesystem>
#include <format>
#include <fstream>
#include <functional>
#include <iostream>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "packetloom/analysis.hpp"
#include "packetloom/report.hpp"

namespace {

using namespace packetloom;

constexpr int exit_success = 0;
constexpr int exit_failure = 1;
constexpr int exit_usage = 2;
constexpr int exit_findings = 3;

constexpr std::string_view usage_text = R"(packetloom 1.0.0  offline capture analyser

usage
  packetloom analyze <capture> [options]     flows, dns, tls and findings
  packetloom packets <capture>               one JSON object per packet
  packetloom extract <capture> --flow <id> --side client|server --output <file>
                                             write one reassembled TCP stream

analyze options
  --json <file>              write the JSON report, use - for standard output
  --pretty                   indent the JSON report
  --report-flows <n>         most flows in the JSON report (5000)
  --report-dns <n>           most dns lookups in the JSON report (5000)
  --max-flows <n>            most flows tracked at once in memory (2000000)
  --fail-on-findings         exit with code 3 when anything was found

detector options
  --scan-window <s>          60    --scan-ports <n>           20
  --sweep-hosts <n>          20    --flood-window <s>         10
  --flood-syns <n>           200   --flood-completed <ratio>  0.2
  --tunnel-names <n>         25    --tunnel-length <chars>    25
  --tunnel-entropy <bits>    3.5   --beacon-contacts <n>      8
  --beacon-interval <s>      5     --beacon-jitter <ratio>    0.15

exit codes
  0 finished   1 the capture could not be read   2 wrong usage   3 findings
)";

class UsageError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

template <typename Number>
Number parse_number(std::string_view option, std::string_view text) {
  Number number{};
  const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), number);
  if (error != std::errc{} || end != text.data() + text.size() || !(number >= Number{})) {
    throw UsageError(std::format("{} needs a number that is zero or more, got '{}'", option, text));
  }
  return number;
}

struct AnalyzeArguments {
  std::filesystem::path capture;
  std::optional<std::string> json;
  AnalysisOptions analysis;
  ReportOptions report;
  bool fail_on_findings = false;
};

class ArgumentList {
 public:
  explicit ArgumentList(std::vector<std::string> arguments) : arguments_(std::move(arguments)) {}

  [[nodiscard]] bool empty() const { return position_ == arguments_.size(); }

  std::string next(std::string_view what) {
    if (empty()) {
      throw UsageError(std::format("{} is missing", what));
    }
    return arguments_[position_++];
  }

 private:
  std::vector<std::string> arguments_;
  std::size_t position_ = 0;
};

using NumberTarget = std::function<void(std::string_view, std::string_view)>;

NumberTarget into(std::size_t& target) {
  return [&target](std::string_view option, std::string_view text) { target = parse_number<std::size_t>(option, text); };
}

NumberTarget into(double& target) {
  return [&target](std::string_view option, std::string_view text) {
    target = parse_number<double>(option, text);
    if (target > 1e9) {
      throw UsageError(std::format("{} is too large", option));
    }
  };
}

std::filesystem::path to_path(const std::string& text) {
  return std::filesystem::path(std::u8string(text.begin(), text.end()));
}

std::string to_utf8(const std::filesystem::path& path) {
  const std::u8string text = path.u8string();
  return std::string(text.begin(), text.end());
}

AnalyzeArguments parse_analyze(ArgumentList& arguments) {
  AnalyzeArguments result;
  DetectorOptions& detectors = result.analysis.detectors;
  const std::map<std::string, NumberTarget, std::less<>> numbers = {
      {"--report-flows", into(result.report.max_flows)},
      {"--report-dns", into(result.report.max_dns)},
      {"--max-flows", into(result.analysis.max_flows)},
      {"--scan-window", into(detectors.scan_window_seconds)},
      {"--scan-ports", into(detectors.scan_min_ports)},
      {"--sweep-hosts", into(detectors.sweep_min_hosts)},
      {"--flood-window", into(detectors.flood_window_seconds)},
      {"--flood-syns", into(detectors.flood_min_syns)},
      {"--flood-completed", into(detectors.flood_max_completed_share)},
      {"--tunnel-names", into(detectors.tunnel_min_names)},
      {"--tunnel-length", into(detectors.tunnel_min_length)},
      {"--tunnel-entropy", into(detectors.tunnel_min_entropy)},
      {"--beacon-contacts", into(detectors.beacon_min_contacts)},
      {"--beacon-interval", into(detectors.beacon_min_interval_seconds)},
      {"--beacon-jitter", into(detectors.beacon_max_jitter)},
  };
  while (!arguments.empty()) {
    const std::string argument = arguments.next("argument");
    if (const auto number = numbers.find(argument); number != numbers.end()) {
      number->second(argument, arguments.next(argument + " value"));
    } else if (argument == "--json") {
      result.json = arguments.next("--json target");
    } else if (argument == "--pretty") {
      result.report.pretty = true;
    } else if (argument == "--fail-on-findings") {
      result.fail_on_findings = true;
    } else if (!argument.starts_with("--") && result.capture.empty()) {
      result.capture = to_path(argument);
    } else {
      throw UsageError(std::format("unexpected argument '{}'", argument));
    }
  }
  if (result.capture.empty()) {
    throw UsageError("capture file is missing");
  }
  result.report.file_name = to_utf8(result.capture.filename());
  return result;
}

void write_file(const std::filesystem::path& path, std::string_view content) {
  std::ofstream file(path, std::ios::binary | std::ios::trunc);
  file.write(content.data(), static_cast<std::streamsize>(content.size()));
  file.close();
  if (!file) {
    throw std::runtime_error("cannot write " + to_utf8(path));
  }
}

int run_analyze(ArgumentList& arguments) {
  const AnalyzeArguments parsed = parse_analyze(arguments);
  const Capture capture = load_capture(parsed.capture);
  const Analysis analysis = analyze(capture, parsed.analysis);
  if (parsed.json == "-") {
    std::cout << analysis_to_json(analysis, parsed.report) << '\n';
  } else {
    std::cout << analysis_to_text(analysis, parsed.report);
    if (parsed.json) {
      write_file(to_path(*parsed.json), analysis_to_json(analysis, parsed.report));
      std::cout << "\nReport written to " << *parsed.json << '\n';
    }
  }
  return parsed.fail_on_findings && !analysis.findings.empty() ? exit_findings : exit_success;
}

int run_packets(ArgumentList& arguments) {
  const Capture capture = load_capture(to_path(arguments.next("capture file")));
  if (!arguments.empty()) {
    throw UsageError("packets takes only a capture file");
  }
  for (const CapturedPacket& packet : capture.packets) {
    std::cout << packet_to_json(packet, decode_packet(packet.link_type, packet.data)) << '\n';
  }
  for (const CaptureIssue& issue : capture.issues) {
    std::cerr << "at byte " << issue.offset << ": " << issue.message << '\n';
  }
  return exit_success;
}

class StreamWriter : public StreamObserver {
 public:
  StreamWriter(std::uint64_t flow_id, bool client) : flow_id_(flow_id), client_(client) {}

  void on_stream_data(std::uint64_t flow_id, bool from_client, ByteView data) override {
    if (flow_id == flow_id_ && from_client == client_) {
      bytes.append(data.begin(), data.end());
    }
  }

  void on_stream_gap(std::uint64_t flow_id, bool from_client, std::uint64_t missing_bytes) override {
    if (flow_id == flow_id_ && from_client == client_) {
      missing += missing_bytes;
    }
  }

  std::string bytes;
  std::uint64_t missing = 0;

 private:
  std::uint64_t flow_id_;
  bool client_;
};

int run_extract(ArgumentList& arguments) {
  std::optional<std::string> capture_path;
  std::optional<std::uint64_t> flow_id;
  std::optional<std::string> side;
  std::optional<std::string> output;
  while (!arguments.empty()) {
    const std::string argument = arguments.next("argument");
    if (argument == "--flow") {
      flow_id = parse_number<std::uint64_t>(argument, arguments.next("--flow value"));
    } else if (argument == "--side") {
      side = arguments.next("--side value");
    } else if (argument == "--output") {
      output = arguments.next("--output value");
    } else if (!argument.starts_with("--") && !capture_path) {
      capture_path = argument;
    } else {
      throw UsageError(std::format("unexpected argument '{}'", argument));
    }
  }
  if (!capture_path || !flow_id || !output || (side != "client" && side != "server")) {
    throw UsageError("extract needs a capture, --flow, --side client|server and --output");
  }
  const Capture capture = load_capture(to_path(*capture_path));
  StreamWriter writer(*flow_id, side == "client");
  const Analysis analysis = analyze(capture, {}, &writer);
  if (*flow_id >= analysis.flows.size() || analysis.flows[*flow_id].transport != Transport::tcp) {
    std::cerr << "packetloom: there is no TCP flow with id " << *flow_id << '\n';
    return exit_failure;
  }
  write_file(to_path(*output), writer.bytes);
  std::cout << writer.bytes.size() << " bytes written, " << writer.missing << " bytes missing from the capture\n";
  return exit_success;
}

int dispatch(ArgumentList arguments) {
  const std::string command = arguments.next("command");
  if (command == "analyze") {
    return run_analyze(arguments);
  }
  if (command == "packets") {
    return run_packets(arguments);
  }
  if (command == "extract") {
    return run_extract(arguments);
  }
  if (command == "help" || command == "--help" || command == "-h") {
    std::cout << usage_text;
    return exit_success;
  }
  throw UsageError(std::format("unknown command '{}'", command));
}

int run(std::vector<std::string> arguments) {
  try {
    const int code = dispatch(ArgumentList(std::move(arguments)));
    std::cout.flush();
    return std::cout ? code : exit_failure;
  } catch (const UsageError& error) {
    std::cerr << "packetloom: " << error.what() << "\nrun packetloom help for the options\n";
    return exit_usage;
  } catch (const std::exception& error) {
    std::cerr << "packetloom: " << error.what() << '\n';
    return exit_failure;
  }
}

}

#ifdef _WIN32
int wmain(int count, wchar_t** values) {
  std::vector<std::string> arguments;
  try {
    for (int i = 1; i < count; ++i) {
      arguments.push_back(to_utf8(std::filesystem::path(values[i])));
    }
  } catch (const std::exception& error) {
    std::cerr << "packetloom: " << error.what() << '\n';
    return exit_usage;
  }
  return run(std::move(arguments));
}
#else
int main(int count, char** values) {
  return run(std::vector<std::string>(values + 1, values + count));
}
#endif
