#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

namespace packetloom {

using ByteView = std::span<const std::uint8_t>;

enum class Endian { big, little };

class ByteReader {
 public:
  explicit ByteReader(ByteView data, Endian endian = Endian::big) noexcept
      : data_(data), endian_(endian) {}

  [[nodiscard]] bool ok() const noexcept { return ok_; }
  [[nodiscard]] std::size_t position() const noexcept { return position_; }
  [[nodiscard]] std::size_t remaining() const noexcept { return data_.size() - position_; }
  [[nodiscard]] ByteView rest() const noexcept { return data_.subspan(position_); }

  void set_endian(Endian endian) noexcept { endian_ = endian; }

  std::uint8_t u8() noexcept { return static_cast<std::uint8_t>(integer(1)); }
  std::uint16_t u16() noexcept { return static_cast<std::uint16_t>(integer(2)); }
  std::uint32_t u24() noexcept { return static_cast<std::uint32_t>(integer(3)); }
  std::uint32_t u32() noexcept { return static_cast<std::uint32_t>(integer(4)); }
  std::uint64_t u64() noexcept { return integer(8); }

  ByteView bytes(std::size_t count) noexcept {
    if (!ok_ || count > remaining()) {
      ok_ = false;
      return {};
    }
    const ByteView view = data_.subspan(position_, count);
    position_ += count;
    return view;
  }

  void skip(std::size_t count) noexcept { static_cast<void>(bytes(count)); }

  void seek(std::size_t position) noexcept {
    if (position > data_.size()) {
      ok_ = false;
      return;
    }
    position_ = position;
  }

 private:
  std::uint64_t integer(std::size_t width) noexcept {
    std::uint64_t value = 0;
    const ByteView view = bytes(width);
    for (std::size_t i = 0; i < view.size(); ++i) {
      const std::size_t index = endian_ == Endian::big ? i : view.size() - 1 - i;
      value = (value << 8) | view[index];
    }
    return value;
  }

  ByteView data_;
  std::size_t position_ = 0;
  Endian endian_;
  bool ok_ = true;
};

}
