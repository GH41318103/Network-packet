#pragma once

#include <cstdint>
#include <string>

class IPv4Header {
public:
    uint8_t version = 0;
    uint8_t ihl = 0;
    uint16_t totalLength = 0;
    uint16_t fragmentOffset = 0; // In bytes
    bool moreFragments = false;
    uint8_t ttl = 0;
    uint8_t protocol = 0;
    uint32_t sourceAddress = 0;
    uint32_t destinationAddress = 0;

    static constexpr size_t MIN_SIZE = 20;

    static IPv4Header parse(const uint8_t* data, size_t length, bool& ok) {
        IPv4Header header;
        ok = false;
        if (!data || length < MIN_SIZE) {
            return header;
        }
        header.version = data[0] >> 4;
        header.ihl = data[0] & 0x0F;
        if (header.ihl < 5 || length < header.ihl * 4) {
            return header;
        }
        header.totalLength = static_cast<uint16_t>(data[2] << 8 | data[3]);
        const uint16_t fragment = static_cast<uint16_t>(data[6] << 8 | data[7]);
        header.fragmentOffset = static_cast<uint16_t>((fragment & 0x1FFF) * 8);
        header.moreFragments = (fragment & 0x2000) != 0;
        header.ttl = data[8];
        header.protocol = data[9];
        header.sourceAddress = parseAddress(data + 12);
        header.destinationAddress = parseAddress(data + 16);
        ok = true;
        return header;
    }

    size_t headerLength() const {
        return ihl * 4;
    }

    bool isFragment() const {
        return moreFragments || fragmentOffset > 0;
    }

    std::string toString() const {
        return "IPv4(src=" + formatAddress(sourceAddress) + ", dst=" + formatAddress(destinationAddress) + ", proto=" + std::to_string(protocol) +
               (isFragment() ? ", fragment offset=" + std::to_string(fragmentOffset) : "") + ")";
    }

private:
    static uint32_t parseAddress(const uint8_t* bytes) {
        return (static_cast<uint32_t>(bytes[0]) << 24) |
               (static_cast<uint32_t>(bytes[1]) << 16) |
               (static_cast<uint32_t>(bytes[2]) << 8) |
               static_cast<uint32_t>(bytes[3]);
    }

    static std::string formatAddress(uint32_t address) {
        return std::to_string((address >> 24) & 0xFF) + "." +
               std::to_string((address >> 16) & 0xFF) + "." +
               std::to_string((address >> 8) & 0xFF) + "." +
               std::to_string(address & 0xFF);
    }
};
