#pragma once

#include "Packet.h"
#include <cstdint>

struct CapturedPacket {
    Packet packet;
    long long timestampSeconds = 0;
    long timestampMicroseconds = 0;
    uint32_t capturedLength = 0;
    uint32_t originalLength = 0;
};
