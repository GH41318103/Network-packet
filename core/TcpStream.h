#pragma once

#include "CapturedPacket.h"

#include <QString>

#include <cstddef>
#include <cstdint>
#include <vector>

struct StreamChunk {
    bool forward = true;     // Sent by the source of the selected packet
    size_t missingBefore = 0; // Bytes lost in this direction just before data
    std::vector<uint8_t> data;
};

// Rebuilds the conversation that selected belongs to, in the order it took place.
// Retransmitted bytes are dropped and out-of-order segments are put back in place.
std::vector<StreamChunk> reassembleTcpStream(const std::vector<CapturedPacket>& packets,
                                             const Packet& selected);

QString followStreamText(const std::vector<CapturedPacket>& packets, const Packet& selected);
