#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <string>

class IPv6Header {
public:
    static constexpr size_t SIZE = 40;

    uint8_t version = 0;
    uint8_t trafficClass = 0;
    uint32_t flowLabel = 0;
    uint16_t payloadLength = 0;
    uint8_t nextHeader = 0;
    uint8_t hopLimit = 0;
    std::array<uint8_t, 16> sourceAddress{};
    std::array<uint8_t, 16> destinationAddress{};

    static IPv6Header parse(const uint8_t* data, size_t length, bool& ok) {
        IPv6Header header;
        ok = false;
        if (!data || length < SIZE) {
            return header;
        }

        header.version = data[0] >> 4;
        header.trafficClass = static_cast<uint8_t>((data[0] & 0x0F) << 4 | (data[1] >> 4));
        header.flowLabel = (static_cast<uint32_t>(data[1] & 0x0F) << 16) |
                           (static_cast<uint32_t>(data[2]) << 8) |
                           static_cast<uint32_t>(data[3]);
        header.payloadLength = static_cast<uint16_t>(data[4] << 8 | data[5]);
        header.nextHeader = data[6];
        header.hopLimit = data[7];

        std::copy(data + 8, data + 24, header.sourceAddress.begin());
        std::copy(data + 24, data + 40, header.destinationAddress.begin());

        ok = header.version == 6;
        return header;
    }

    size_t headerLength() const {
        return SIZE;
    }

    std::string toString() const {
        return "IPv6(src=" + formatAddress(sourceAddress) + ", dst=" + formatAddress(destinationAddress) + ", nextHeader=" + std::to_string(nextHeader) + ")";
    }

private:
    static std::string formatAddress(const std::array<uint8_t, 16>& address) {
        char buffer[64];
        std::snprintf(buffer, sizeof(buffer), "%02X%02X:%02X%02X:%02X%02X:%02X%02X:%02X%02X:%02X%02X:%02X%02X:%02X%02X",
                      address[0], address[1], address[2], address[3],
                      address[4], address[5], address[6], address[7],
                      address[8], address[9], address[10], address[11],
                      address[12], address[13], address[14], address[15]);
        return std::string(buffer);
    }
};
