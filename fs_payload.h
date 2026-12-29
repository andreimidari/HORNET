#ifndef FS_PAYLOAD
#define FS_PAYLOAD

#include "forwarding_segment.h"

#include <cstddef>
#include <cstdint>
#include <array>
#include <optional>
#include <vector>
#include <span>

constexpr std::size_t kMacSize {16};
constexpr std::size_t kMaxPathLength = 7; // max is 14 but average is 7
constexpr std::size_t kFSBlockSize{sizeof(FS) + kMacSize};
constexpr std::size_t kFSPayloadSize{kFSBlockSize * kMaxPathLength};

struct FSBlock{
    FS fs{};
    std::array<uint8_t, kMacSize> mac{};
};


using FSPayload = std::array<FSBlock, kMaxPathLength>;
using HopSecret = std::array<std::uint8_t, 16>;

FSPayload INIT_FS_PAYLOAD();
void ADD_FS(FSPayload& payload, const FS& fs, const HopSecret& s);
std::optional<std::vector<FS>> RETRIEVE_FSES(FSPayload& payload, std::span<const HopSecret> hop_secrets);

#endif
