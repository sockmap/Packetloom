#pragma once

#include <cstdint>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <vector>

#include "packetloom/byte_reader.hpp"

namespace packetloom {

enum class CaptureFormat { pcap, pcapng };

struct CapturedPacket {
  std::uint64_t number = 0;
  std::int64_t timestamp_ns = 0;
  std::uint32_t original_length = 0;
  std::uint32_t link_type = 0;
  ByteView data;
};

struct CaptureIssue {
  std::uint64_t offset = 0;
  std::string message;
};

struct Capture {
  Capture() = default;
  Capture(const Capture&) = delete;
  Capture& operator=(const Capture&) = delete;
  Capture(Capture&&) noexcept = default;
  Capture& operator=(Capture&&) noexcept = default;

  CaptureFormat format = CaptureFormat::pcap;
  std::vector<std::uint8_t> storage;
  std::vector<CapturedPacket> packets;
  std::vector<CaptureIssue> issues;
};

class CaptureError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

Capture parse_capture(std::vector<std::uint8_t> bytes);
Capture load_capture(const std::filesystem::path& path);

const char* format_name(CaptureFormat format) noexcept;

}
