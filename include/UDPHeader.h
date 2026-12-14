#pragma once

#include <cstdint>
#include <string>

class UDPHeader {
public:
    uint16_t sourcePort = 0;
    uint16_t destinationPort = 0;
    uint16_t length = 0;
    uint16_t checksum = 0;

    static constexpr size_t SIZE = 8;

    static UDPHeader parse(const uint8_t* data, size_t dataLength, bool& ok) {
        UDPHeader header;
        ok = false;
        if (!data || dataLength < SIZE) {
            return header;
        }
        header.sourcePort = static_cast<uint16_t>(data[0] << 8 | data[1]);
        header.destinationPort = static_cast<uint16_t>(data[2] << 8 | data[3]);
        header.length = static_cast<uint16_t>(data[4] << 8 | data[5]);
        header.checksum = static_cast<uint16_t>(data[6] << 8 | data[7]);
        ok = true;
        return header;
    }

    std::string toString() const {
        return "UDP(srcPort=" + std::to_string(sourcePort) + ", dstPort=" + std::to_string(destinationPort) + ", len=" + std::to_string(length) + ")";
    }
};
