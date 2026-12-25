#include "json_check.hpp"

#include <cctype>
#include <cstddef>

namespace packetloom::testing {
namespace {

class JsonChecker {
 public:
  explicit JsonChecker(std::string_view text) : text_(text) {}

  bool run() { return value() && (skip_space(), position_ == text_.size()); }

 private:
  void skip_space() {
    while (position_ < text_.size() && (text_[position_] == ' ' || text_[position_] == '\n')) {
      ++position_;
    }
  }

  bool accept(char expected) {
    skip_space();
    if (position_ < text_.size() && text_[position_] == expected) {
      ++position_;
      return true;
    }
    return false;
  }

  bool literal(std::string_view word) {
    if (text_.substr(position_, word.size()) != word) {
      return false;
    }
    position_ += word.size();
    return true;
  }

  bool value() {
    skip_space();
    if (position_ >= text_.size()) {
      return false;
    }
    switch (text_[position_]) {
      case '{':
        return members('{', '}', true);
      case '[':
        return members('[', ']', false);
      case '"':
        return string();
      case 't':
        return literal("true");
      case 'f':
        return literal("false");
      case 'n':
        return literal("null");
      default:
        return number();
    }
  }

  bool members(char open, char close, bool keyed) {
    accept(open);
    if (accept(close)) {
      return true;
    }
    do {
      if (keyed && (skip_space(), !string() || !accept(':'))) {
        return false;
      }
      if (!value()) {
        return false;
      }
    } while (accept(','));
    return accept(close);
  }

  bool string() {
    if (!literal("\"")) {
      return false;
    }
    while (position_ < text_.size() && text_[position_] != '"') {
      const auto character = static_cast<unsigned char>(text_[position_]);
      if (character < 0x20) {
        return false;
      }
      position_ += character == '\\' ? 2u : 1u;
    }
    return position_ < text_.size() && literal("\"");
  }

  bool digits() {
    const std::size_t start = position_;
    while (position_ < text_.size() && std::isdigit(static_cast<unsigned char>(text_[position_])) != 0) {
      ++position_;
    }
    return position_ > start;
  }

  bool number() {
    literal("-");
    if (!digits() || (literal(".") && !digits())) {
      return false;
    }
    if (literal("e") && ((!literal("+") && !literal("-")) || !digits())) {
      return false;
    }
    return true;
  }

  std::string_view text_;
  std::size_t position_ = 0;
};

}

bool is_valid_json(std::string_view text) {
  return JsonChecker(text).run();
}

}
