#pragma once

#include <format>
#include <functional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

namespace packetloom::testing {

struct TestCase {
  std::string name;
  std::function<void()> body;
};

std::vector<TestCase>& registry();

struct Registration {
  Registration(std::string name, std::function<void()> body) { registry().push_back({std::move(name), std::move(body)}); }
};

class Failure : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

[[noreturn]] void fail(std::string_view expression, const char* file, int line, std::string_view detail);

template <typename Value>
std::string describe(const Value& value) {
  if constexpr (std::is_default_constructible_v<std::formatter<Value, char>>) {
    return std::format("{}", value);
  } else {
    return "value";
  }
}

template <typename Left, typename Right>
void check_equal(const Left& left, const Right& right, std::string_view expression, const char* file, int line) {
  if (!(left == right)) {
    fail(expression, file, line, std::format("{} is not {}", describe(left), describe(right)));
  }
}

}

#define PACKETLOOM_JOIN_INNER(a, b) a##b
#define PACKETLOOM_JOIN(a, b) PACKETLOOM_JOIN_INNER(a, b)
#define TEST(name)                                                                                              \
  static void PACKETLOOM_JOIN(test_body_, __LINE__)();                                                          \
  static const ::packetloom::testing::Registration PACKETLOOM_JOIN(test_registration_, __LINE__)(               \
      name, PACKETLOOM_JOIN(test_body_, __LINE__));                                                             \
  static void PACKETLOOM_JOIN(test_body_, __LINE__)()
#define CHECK(expression)                                                             \
  do {                                                                                \
    if (!(expression)) {                                                              \
      ::packetloom::testing::fail(#expression, __FILE__, __LINE__, "was false");      \
    }                                                                                 \
  } while (false)
#define CHECK_EQUAL(left, right) \
  ::packetloom::testing::check_equal((left), (right), #left " == " #right, __FILE__, __LINE__)
