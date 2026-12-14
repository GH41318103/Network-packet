#pragma once

#include "Packet.h"
#include <cstddef>

class PacketParser {
public:
    Packet parse(const std::vector<uint8_t>& bytes) const {
        Packet packet(bytes);
        bool ok = false;
        packet.hasEthernet = false;
        packet.hasIPv4 = false;
        packet.hasIPv6 = false;
        packet.hasARP = false;
        packet.hasUDP = false;
        packet.hasTCP = false;

        if (bytes.size() >= EthernetHeader::SIZE) {
            packet.ethernet = EthernetHeader::parse(bytes.data(), bytes.size(), ok);
            packet.hasEthernet = ok;
        }

        if (!packet.hasEthernet) {
            return packet;
        }

        const size_t offset = EthernetHeader::SIZE;
        if (packet.ethernet.etherType == 0x0800) {
            packet.ipv4 = IPv4Header::parse(bytes.data() + offset, bytes.size() - offset, ok);
            packet.hasIPv4 = ok && packet.ipv4.version == 4;
            if (packet.hasIPv4) {
                if (packet.ipv4.protocol == 6) {
                    const size_t tcpOffset = offset + packet.ipv4.headerLength();
                    packet.tcp = TCPHeader::parse(bytes.data() + tcpOffset, bytes.size() - tcpOffset, ok);
                    packet.hasTCP = ok;
                } else if (packet.ipv4.protocol == 17) {
                    const size_t udpOffset = offset + packet.ipv4.headerLength();
                    packet.udp = UDPHeader::parse(bytes.data() + udpOffset, bytes.size() - udpOffset, ok);
                    packet.hasUDP = ok;
                }
            }
        } else if (packet.ethernet.etherType == 0x86DD) {
            packet.ipv6 = IPv6Header::parse(bytes.data() + offset, bytes.size() - offset, ok);
            packet.hasIPv6 = ok && packet.ipv6.version == 6;
            if (packet.hasIPv6) {
                if (packet.ipv6.nextHeader == 6) {
                    const size_t tcpOffset = offset + packet.ipv6.headerLength();
                    packet.tcp = TCPHeader::parse(bytes.data() + tcpOffset, bytes.size() - tcpOffset, ok);
                    packet.hasTCP = ok;
                } else if (packet.ipv6.nextHeader == 17) {
                    const size_t udpOffset = offset + packet.ipv6.headerLength();
                    packet.udp = UDPHeader::parse(bytes.data() + udpOffset, bytes.size() - udpOffset, ok);
                    packet.hasUDP = ok;
                }
            }
        } else if (packet.ethernet.etherType == 0x0806) {
            packet.arp = ARPHeader::parse(bytes.data() + offset, bytes.size() - offset, ok);
            packet.hasARP = ok;
        }

        return packet;
    }
};
