#include <iostream>

#include "harness.hpp"

namespace packetloom::testing {

std::vector<TestCase>& registry() {
  static std::vector<TestCase> cases;
  return cases;
}

void fail(std::string_view expression, const char* file, int line, std::string_view detail) {
  throw Failure(std::format("{}:{}: {} ({})", file, line, expression, detail));
}

}

int main(int count, char** values) {
  const std::string filter = count > 1 ? values[1] : "";
  std::size_t passed = 0;
  std::size_t failed = 0;
  for (const auto& test : packetloom::testing::registry()) {
    if (!test.name.starts_with(filter)) {
      continue;
    }
    try {
      test.body();
      ++passed;
    } catch (const std::exception& error) {
      ++failed;
      std::cout << "FAILED " << test.name << "\n  " << error.what() << '\n';
    }
  }
  std::cout << passed << " passed, " << failed << " failed\n";
  return failed == 0 && passed > 0 ? 0 : 1;
}
