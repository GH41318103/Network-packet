#pragma once

#include "CapturedPacket.h"

#include <cstddef>
#include <cstdint>
#include <vector>

struct RetentionLimits {
    size_t packets = 100000;
    int64_t bytes = 512LL * 1024 * 1024;
};

// Approximate memory used by one packet in the list.
inline int64_t memorySize(const CapturedPacket& packet) {
    return static_cast<int64_t>(sizeof(CapturedPacket) + packet.packet.rawData.size());
}

// How many of the oldest packets to discard so that the list stays within the limits.
// Once a limit is exceeded the list shrinks to 90% of it, because discarding packets
// moves all the others and should not happen on every update.
inline size_t packetsToDiscard(const std::vector<CapturedPacket>& packets, int64_t bytes,
                               const RetentionLimits& limits) {
    if (packets.size() <= limits.packets && bytes <= limits.bytes) {
        return 0;
    }
    const size_t targetPackets = limits.packets - limits.packets / 10;
    const int64_t targetBytes = limits.bytes - limits.bytes / 10;
    size_t count = 0;
    while (count + 1 < packets.size() &&
           (packets.size() - count > targetPackets || bytes > targetBytes)) {
        bytes -= memorySize(packets[count]);
        ++count;
    }
    return count;
}
