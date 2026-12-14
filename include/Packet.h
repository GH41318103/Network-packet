#pragma once

#include "ARPHeader.h"
#include "EthernetHeader.h"
#include "IPv4Header.h"
#include "IPv6Header.h"
#include "TCPHeader.h"
#include "UDPHeader.h"
#include <cstdint>
#include <string>
#include <vector>

class Packet {
public:
    std::vector<uint8_t> rawData;
    EthernetHeader ethernet;
    IPv4Header ipv4;
    IPv6Header ipv6;
    ARPHeader arp;
    UDPHeader udp;
    TCPHeader tcp;
    bool hasEthernet = false;
    bool hasIPv4 = false;
    bool hasIPv6 = false;
    bool hasARP = false;
    bool hasUDP = false;
    bool hasTCP = false;

    Packet() = default;
    explicit Packet(const std::vector<uint8_t>& bytes) : rawData(bytes) {}

    std::string summary() const {
        std::string result = "Packet(";
        bool hasContent = false;

        if (hasEthernet) {
            result += ethernet.toString();
            hasContent = true;
        }
        if (hasIPv4) {
            if (hasContent) result += ", ";
            result += ipv4.toString();
            hasContent = true;
        } else if (hasIPv6) {
            if (hasContent) result += ", ";
            result += ipv6.toString();
            hasContent = true;
        } else if (hasARP) {
            if (hasContent) result += ", ";
            result += arp.toString();
            hasContent = true;
        }
        if (hasTCP) {
            if (hasContent) result += ", ";
            result += tcp.toString();
            hasContent = true;
        }
        if (hasUDP) {
            if (hasContent) result += ", ";
            result += udp.toString();
            hasContent = true;
        }
        if (!hasContent) {
            result += "raw";
        }
        result += ")";
        return result;
    }
};
