#include "packetloom/text.hpp"

#include <array>
#include <cmath>
#include <format>

namespace packetloom {

std::string escape_label(ByteView bytes, bool escape_dots) {
  std::string text;
  text.reserve(bytes.size());
  for (const std::uint8_t byte : bytes) {
    if (byte <= 0x20 || byte >= 0x7f) {
      text += std::format("\\{:03}", byte);
    } else if (byte == '\\' || (byte == '.' && escape_dots)) {
      text += '\\';
      text += static_cast<char>(byte);
    } else {
      text += static_cast<char>(byte);
    }
  }
  return text;
}

std::string lowercase(std::string_view text) {
  std::string result(text);
  for (char& character : result) {
    if (character >= 'A' && character <= 'Z') {
      character = static_cast<char>(character - 'A' + 'a');
    }
  }
  return result;
}

double shannon_entropy(std::string_view text) {
  if (text.empty()) {
    return 0.0;
  }
  std::array<std::size_t, 256> counts{};
  for (const char character : text) {
    ++counts[static_cast<unsigned char>(character)];
  }
  double entropy = 0.0;
  for (const std::size_t count : counts) {
    if (count > 0) {
      const double share = static_cast<double>(count) / static_cast<double>(text.size());
      entropy -= share * std::log2(share);
    }
  }
  return entropy;
}

}
