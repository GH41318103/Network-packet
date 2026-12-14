#pragma once

#include <array>
#include <cstdint>
#include <cstdio>
#include <string>

class ARPHeader {
public:
    static constexpr size_t SIZE = 28;

    uint16_t hardwareType = 0;
    uint16_t protocolType = 0;
    uint8_t hardwareSize = 0;
    uint8_t protocolSize = 0;
    uint16_t opcode = 0;
    std::array<uint8_t, 6> senderMac{};
    uint32_t senderIp = 0;
    std::array<uint8_t, 6> targetMac{};
    uint32_t targetIp = 0;

    static ARPHeader parse(const uint8_t* data, size_t length, bool& ok) {
        ARPHeader header;
        ok = false;
        if (!data || length < SIZE) {
            return header;
        }
        header.hardwareType = static_cast<uint16_t>(data[0] << 8 | data[1]);
        header.protocolType = static_cast<uint16_t>(data[2] << 8 | data[3]);
        header.hardwareSize = data[4];
        header.protocolSize = data[5];
        header.opcode = static_cast<uint16_t>(data[6] << 8 | data[7]);
        for (size_t i = 0; i < 6; ++i) {
            header.senderMac[i] = data[8 + i];
            header.targetMac[i] = data[18 + i];
        }
        header.senderIp = parseAddress(data + 14);
        header.targetIp = parseAddress(data + 24);
        ok = true;
        return header;
    }

    std::string toString() const {
        return "ARP(op=" + std::to_string(opcode) + ", sender=" + formatMac(senderMac) + "/" + formatAddress(senderIp) + ", target=" + formatMac(targetMac) + "/" + formatAddress(targetIp) + ")";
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

    static std::string formatMac(const std::array<uint8_t, 6>& addr) {
        char buffer[18];
        std::snprintf(buffer, sizeof(buffer), "%02X:%02X:%02X:%02X:%02X:%02X",
                      addr[0], addr[1], addr[2], addr[3], addr[4], addr[5]);
        return std::string(buffer);
    }
};
