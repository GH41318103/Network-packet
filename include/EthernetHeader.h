#pragma once

#include <array>
#include <cstdint>
#include <string>

class EthernetHeader {
public:
    static constexpr size_t SIZE = 14;
    using Address = std::array<uint8_t, 6>;

    Address destination;
    Address source;
    uint16_t etherType = 0;

    static EthernetHeader parse(const uint8_t* data, size_t length, bool& ok) {
        EthernetHeader header;
        ok = false;
        if (!data || length < SIZE) {
            return header;
        }
        for (size_t i = 0; i < 6; ++i) {
            header.destination[i] = data[i];
            header.source[i] = data[6 + i];
        }
        header.etherType = static_cast<uint16_t>(data[12] << 8 | data[13]);
        ok = true;
        return header;
    }

    std::string toString() const {
        auto formatMac = [&](const Address& addr) {
            char buffer[18];
            snprintf(buffer, sizeof(buffer), "%02X:%02X:%02X:%02X:%02X:%02X",
                     addr[0], addr[1], addr[2], addr[3], addr[4], addr[5]);
            return std::string(buffer);
        };
        return "Ethernet(src=" + formatMac(source) + ", dst=" + formatMac(destination) + ", type=0x" + intToHex(etherType) + ")";
    }

private:
    static std::string intToHex(uint16_t value) {
        char buffer[8];
        snprintf(buffer, sizeof(buffer), "%04X", value);
        return std::string(buffer);
    }
};
