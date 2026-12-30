#ifndef FORWARDING_SEGMENT
#define FORWARDING_SEGMENT

#include <array>
#include <chrono>
#include <cstdint>
#include <string>

using Key = std::array<uint8_t, 16>;
using FS = std::array<uint8_t, 32>;

struct FSState {
    std::array<std::uint8_t, 16> s{};
    std::array<std::uint8_t, 8> R{};
    std::chrono::system_clock::time_point EXP{};
};

Key derive_prp_key(const std::string& SV);

std::array<uint8_t, 32> serialize_state(const std::array<uint8_t, 16>& s, const std::array<uint8_t, 8>& R,
    std::chrono::system_clock::time_point EXP );

FS FS_CREATE(const std::string& SV, const std::array<uint8_t, 16>& s,
    const std::array<uint8_t, 8>& R, std::chrono::system_clock::time_point EXP);

std::optional<FSState> FS_OPEN(const std::string& SV, const FS& fs);

#endif
