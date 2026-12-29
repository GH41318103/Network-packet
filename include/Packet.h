#pragma once

#include "ARPHeader.h"
#include "EthernetHeader.h"
#include "IPv4Header.h"
#include "IPv6Header.h"
#include "TCPHeader.h"
#include "UDPHeader.h"
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

// Values returned by pcap_datalink().
namespace LinkType {
constexpr int Null = 0; // BSD loopback, used by the Npcap loopback adapter
constexpr int Ethernet = 1;

constexpr bool isRawIp(int linkType) {
    return linkType == 12 || linkType == 14 || linkType == 101;
}
} // namespace LinkType

class Packet {
public:
    int linkType = LinkType::Ethernet;
    size_t linkHeaderLength = EthernetHeader::SIZE;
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

    // Offset of the TCP/UDP header. Only meaningful for IPv4 and IPv6 packets.
    size_t transportOffset() const {
        return linkHeaderLength + (hasIPv4 ? ipv4.headerLength() : ipv6.headerLength());
    }

    // End of the IP packet inside rawData, which excludes Ethernet padding.
    size_t networkEnd() const {
        size_t length = 0;
        if (hasIPv4 && ipv4.totalLength >= ipv4.headerLength()) {
            length = ipv4.totalLength;
        } else if (hasIPv6 && ipv6.payloadLength > 0) {
            length = ipv6.headerLength() + ipv6.payloadLength;
        }
        // The length is 0 when segmentation offload lets the adapter fill it in later.
        return length == 0 ? rawData.size() : std::min(rawData.size(), linkHeaderLength + length);
    }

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
