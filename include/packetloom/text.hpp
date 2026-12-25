#pragma once

#include <string>
#include <string_view>

#include "packetloom/byte_reader.hpp"

namespace packetloom {

std::string escape_label(ByteView bytes, bool escape_dots);
std::string lowercase(std::string_view text);
double shannon_entropy(std::string_view text);

}
