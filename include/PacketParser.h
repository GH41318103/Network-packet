#pragma once

#include "Packet.h"
#include <cstddef>

class PacketParser {
public:
    Packet parse(const std::vector<uint8_t>& bytes, int linkType = LinkType::Ethernet) const {
        Packet packet(bytes);
        packet.linkType = linkType;

        uint16_t etherType = 0;
        if (linkType == LinkType::Ethernet) {
            packet.linkHeaderLength = EthernetHeader::SIZE;
            packet.ethernet = EthernetHeader::parse(bytes.data(), bytes.size(), packet.hasEthernet);
            if (!packet.hasEthernet) {
                return packet;
            }
            etherType = packet.ethernet.etherType;
        } else if (linkType == LinkType::Null) {
            packet.linkHeaderLength = 4;
            etherType = loopbackEtherType(bytes);
        } else if (LinkType::isRawIp(linkType)) {
            packet.linkHeaderLength = 0;
            etherType = rawIpEtherType(bytes);
        } else {
            packet.linkHeaderLength = 0;
        }

        // Every branch above that sets etherType has checked the link header length.
        const uint8_t* data = bytes.data() + packet.linkHeaderLength;
        if (etherType == ETHERTYPE_IPV4) {
            const size_t length = bytes.size() - packet.linkHeaderLength;
            bool ok = false;
            packet.ipv4 = IPv4Header::parse(data, length, ok);
            packet.hasIPv4 = ok && packet.ipv4.version == 4;
            // Only the first fragment carries the TCP/UDP header.
            if (packet.hasIPv4 && packet.ipv4.fragmentOffset == 0) {
                parseTransport(packet, packet.ipv4.protocol);
            }
        } else if (etherType == ETHERTYPE_IPV6) {
            const size_t length = bytes.size() - packet.linkHeaderLength;
            packet.ipv6 = IPv6Header::parse(data, length, packet.hasIPv6);
            if (packet.hasIPv6) {
                parseTransport(packet, packet.ipv6.nextHeader);
            }
        } else if (etherType == ETHERTYPE_ARP) {
            const size_t length = bytes.size() - packet.linkHeaderLength;
            packet.arp = ARPHeader::parse(data, length, packet.hasARP);
        }

        return packet;
    }

private:
    static constexpr uint16_t ETHERTYPE_IPV4 = 0x0800;
    static constexpr uint16_t ETHERTYPE_ARP = 0x0806;
    static constexpr uint16_t ETHERTYPE_IPV6 = 0x86DD;

    static void parseTransport(Packet& packet, uint8_t protocol) {
        const size_t offset = packet.transportOffset();
        const uint8_t* data = packet.rawData.data() + offset;
        const size_t length = packet.rawData.size() - offset;
        if (protocol == 6) {
            packet.tcp = TCPHeader::parse(data, length, packet.hasTCP);
        } else if (protocol == 17) {
            packet.udp = UDPHeader::parse(data, length, packet.hasUDP);
        }
    }

    // The 4-byte header is the address family in the byte order of the capturing host,
    // which may differ from this one when a file is opened.
    static uint16_t loopbackEtherType(const std::vector<uint8_t>& bytes) {
        if (bytes.size() < 4 || bytes[1] != 0 || bytes[2] != 0 ||
            (bytes[0] != 0 && bytes[3] != 0)) {
            return 0;
        }
        switch (bytes[0] | bytes[3]) {
        case 2: return ETHERTYPE_IPV4;
        case 23: // Windows
        case 24: // NetBSD, OpenBSD
        case 28: // FreeBSD
        case 30: // macOS
            return ETHERTYPE_IPV6;
        default: return 0;
        }
    }

    static uint16_t rawIpEtherType(const std::vector<uint8_t>& bytes) {
        if (bytes.empty()) {
            return 0;
        }
        const uint8_t version = bytes[0] >> 4;
        return version == 4 ? ETHERTYPE_IPV4 : version == 6 ? ETHERTYPE_IPV6 : 0;
    }
};
