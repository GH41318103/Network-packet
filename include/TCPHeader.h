#pragma once

#include <cstdint>
#include <string>

class TCPHeader {
public:
    uint16_t sourcePort = 0;
    uint16_t destinationPort = 0;
    uint32_t sequenceNumber = 0;
    uint32_t acknowledgementNumber = 0;
    uint8_t dataOffset = 0;
    uint16_t flags = 0;

    static constexpr size_t MIN_SIZE = 20;

    static TCPHeader parse(const uint8_t* data, size_t length, bool& ok) {
        TCPHeader header;
        ok = false;
        if (!data || length < MIN_SIZE) {
            return header;
        }
        header.sourcePort = static_cast<uint16_t>(data[0] << 8 | data[1]);
        header.destinationPort = static_cast<uint16_t>(data[2] << 8 | data[3]);
        header.sequenceNumber = static_cast<uint32_t>(data[4] << 24 | data[5] << 16 | data[6] << 8 | data[7]);
        header.acknowledgementNumber = static_cast<uint32_t>(data[8] << 24 | data[9] << 16 | data[10] << 8 | data[11]);
        header.dataOffset = data[12] >> 4;
        if (header.dataOffset < 5 || length < header.dataOffset * 4) {
            return header;
        }
        header.flags = static_cast<uint16_t>((data[12] & 0x01) << 8 | data[13]);
        ok = true;
        return header;
    }

    bool isSyn() const {
        return (flags & 0x002) != 0;
    }

    bool isAck() const {
        return (flags & 0x010) != 0;
    }

    std::string toString() const {
        return "TCP(srcPort=" + std::to_string(sourcePort) + ", dstPort=" + std::to_string(destinationPort) + ", SYN=" + std::string(isSyn() ? "1" : "0") + ", ACK=" + std::string(isAck() ? "1" : "0") + ")";
    }
};
