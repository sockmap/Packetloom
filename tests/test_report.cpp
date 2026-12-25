#include "harness.hpp"
#include "json_check.hpp"
#include "packetloom/json_writer.hpp"
#include "packetloom/report.hpp"
#include "scenarios.hpp"

using namespace packetloom;
using namespace packetloom::synth;
using packetloom::testing::is_valid_json;

TEST("report/json writer escapes and nests") {
  JsonWriter json(false);
  json.begin_object().field("text", "a\"b\\c\n\x01").field("flag", true).field("number", -5).field("ratio", 0.5);
  json.key("list").begin_array().value(1).null().begin_object().end_object().end_array();
  json.field("bad", std::numeric_limits<double>::quiet_NaN()).end_object();
  const std::string expected =
      R"({"text":"a\"b\\c\u000a\u0001","flag":true,"number":-5,"ratio":0.5,"list":[1,null,{}],"bad":null})";
  CHECK_EQUAL(json.text(), expected);
}

TEST("report/json is valid in both layouts") {
  const Capture capture = parse_capture(write_pcapng(incident_day()));
  const Analysis analysis = analyze(capture, {});
  ReportOptions options;
  options.file_name = "incident \"day\".pcapng";
  const std::string compact = analysis_to_json(analysis, options);
  options.pretty = true;
  const std::string pretty = analysis_to_json(analysis, options);
  CHECK(is_valid_json(compact));
  CHECK(is_valid_json(pretty));
  CHECK(pretty.size() > compact.size());
  CHECK(!is_valid_json(compact.substr(1)));
  const std::string opening = R"({"schema":"packetloom/1")";
  CHECK(compact.starts_with(opening));
}

TEST("report/limits keep the flows named by findings") {
  const Capture capture = parse_capture(write_pcapng(incident_day()));
  const Analysis analysis = analyze(capture, {});
  ReportOptions options;
  options.max_flows = 300;
  options.max_dns = 1;
  const std::string json = analysis_to_json(analysis, options);
  CHECK(is_valid_json(json));
  const std::uint64_t referenced = analysis.findings.back().flow_ids.front();
  CHECK(json.find(std::format("{{\"id\":{},\"transport\"", referenced)) != std::string::npos);
  CHECK(json.find(std::format("\"flows\":{}", analysis.flows.size())) != std::string::npos);
}

TEST("report/text names every finding") {
  const Capture capture = parse_capture(write_pcapng(incident_day()));
  const Analysis analysis = analyze(capture, {});
  const std::string text = analysis_to_text(analysis, {});
  for (const Finding& finding : analysis.findings) {
    CHECK(text.find(finding.summary) != std::string::npos);
  }
  CHECK(text.find("2026-01-01") != std::string::npos);
  CHECK(text.find("(limit: at least 200)") != std::string::npos);
  CHECK(text.find("(limit: at most 0.15)") != std::string::npos);
}

TEST("report/packet lines are valid json") {
  const Capture capture = parse_capture(write_pcapng(assorted_protocols(default_start)));
  for (const CapturedPacket& packet : capture.packets) {
    CHECK(is_valid_json(packet_to_json(packet, decode_packet(packet.link_type, packet.data))));
  }
}
