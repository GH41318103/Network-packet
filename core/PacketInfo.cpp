#include "PacketInfo.h"

#include "PacketAnalysis.h"

#include <QStringList>

#include <algorithm>
#include <array>
#include <utility>

namespace {

QString ports(uint16_t source, uint16_t destination) {
    return QStringLiteral("%1 → %2").arg(source).arg(destination);
}

QString tcpInfo(const Packet& packet) {
    static const std::array<std::pair<uint16_t, const char*>, 8> names{{
        {0x01, "FIN"}, {0x02, "SYN"}, {0x04, "RST"}, {0x08, "PSH"},
        {0x10, "ACK"}, {0x20, "URG"}, {0x40, "ECE"}, {0x80, "CWR"}}};
    QStringList flags;
    for (const auto& [bit, name] : names) {
        if (packet.tcp.flags & bit) flags << name;
    }
    const size_t begin = packet.transportOffset() + packet.tcp.dataOffset * 4;
    const size_t end = packet.networkEnd();
    return QStringLiteral("%1 [%2] Len=%3")
        .arg(ports(packet.tcp.sourcePort, packet.tcp.destinationPort), flags.join(", "))
        .arg(end > begin ? end - begin : 0);
}

QString udpInfo(const Packet& packet) {
    const uint16_t source = packet.udp.sourcePort;
    const uint16_t destination = packet.udp.destinationPort;
    const bool isMdns = source == 5353 || destination == 5353;
    if (isMdns || source == 53 || destination == 53) {
        const QString dns = dnsInfo(packet.rawData, udpPayloadOffset(packet));
        if (!dns.isEmpty()) {
            return (isMdns ? QStringLiteral("mDNS ") : QStringLiteral("DNS ")) + dns;
        }
    }
    return QStringLiteral("%1 Len=%2")
        .arg(ports(source, destination))
        .arg(std::max(0, packet.udp.length - static_cast<int>(UDPHeader::SIZE)));
}

QString arpInfo(const ARPHeader& arp) {
    const QString sender = formatIPv4(arp.senderIp);
    const QString target = formatIPv4(arp.targetIp);
    if (arp.senderIp == arp.targetIp) {
        return QStringLiteral("Gratuitous ARP for %1").arg(sender);
    }
    switch (arp.opcode) {
    case 1: return QStringLiteral("Who has %1? Tell %2").arg(target, sender);
    case 2: return QStringLiteral("%1 is at %2").arg(sender, formatMac(arp.senderMac));
    default: return QStringLiteral("ARP operation %1").arg(arp.opcode);
    }
}

// Bytes of an ICMP message, which reads as zero past the end of the capture.
class IcmpMessage {
public:
    explicit IcmpMessage(const Packet& packet)
        : bytes(packet.rawData), offset(packet.transportOffset()) {}

    bool has(size_t size) const { return offset + size <= bytes.size(); }
    uint8_t byte(size_t index) const { return has(index + 1) ? bytes[offset + index] : 0; }
    int word(size_t index) const { return byte(index) << 8 | byte(index + 1); }

    QString echo(const char* name) const {
        const QString text = QString::fromLatin1(name);
        return has(8) ? QStringLiteral("%1 id=%2 seq=%3").arg(text).arg(word(4)).arg(word(6)) : text;
    }

    QString other() const {
        return QStringLiteral("type=%1 code=%2").arg(byte(0)).arg(byte(1));
    }

    // Target address of a neighbor solicitation or advertisement.
    QString neighbor(const QString& name) const {
        if (!has(24)) return name;
        std::array<uint8_t, 16> address{};
        std::copy_n(bytes.begin() + offset + 8, address.size(), address.begin());
        return name + QStringLiteral(" for ") + formatIPv6(address);
    }

private:
    const std::vector<uint8_t>& bytes;
    const size_t offset;
};

QString icmpInfo(const Packet& packet) {
    const IcmpMessage message(packet);
    if (!message.has(2)) return QStringLiteral("ICMP");
    const auto describe = [&]() -> QString {
        switch (message.byte(0)) {
        case 0: return message.echo("Echo reply");
        case 3:
            switch (message.byte(1)) {
            case 0: return "Network unreachable";
            case 1: return "Host unreachable";
            case 2: return "Protocol unreachable";
            case 3: return "Port unreachable";
            case 4: return QStringLiteral("Fragmentation needed MTU=%1").arg(message.word(6));
            default: return QStringLiteral("Destination unreachable code=%1").arg(message.byte(1));
            }
        case 5: return "Redirect";
        case 8: return message.echo("Echo request");
        case 11: return "Time to live exceeded";
        default: return message.other();
        }
    };
    return QStringLiteral("ICMP ") + describe();
}

QString icmpv6Info(const Packet& packet) {
    const IcmpMessage message(packet);
    if (!message.has(2)) return QStringLiteral("ICMPv6");
    const auto describe = [&]() -> QString {
        switch (message.byte(0)) {
        case 1:
            return message.byte(1) == 4
                       ? QStringLiteral("Port unreachable")
                       : QStringLiteral("Destination unreachable code=%1").arg(message.byte(1));
        case 2: return "Packet too big";
        case 3: return "Hop limit exceeded";
        case 128: return message.echo("Echo request");
        case 129: return message.echo("Echo reply");
        case 133: return "Router solicitation";
        case 134: return "Router advertisement";
        case 135: return message.neighbor("Neighbor solicitation");
        case 136: return message.neighbor("Neighbor advertisement");
        case 143: return "Multicast listener report";
        default: return message.other();
        }
    };
    return QStringLiteral("ICMPv6 ") + describe();
}

QString ipProtocol(uint8_t protocol) {
    switch (protocol) {
    case 0: return "IPv6 hop-by-hop options";
    case 1: return "ICMP";
    case 2: return "IGMP";
    case 6: return "TCP";
    case 17: return "UDP";
    case 41: return "IPv6 in IPv4";
    case 43: return "IPv6 routing header";
    case 44: return "IPv6 fragment";
    case 47: return "GRE";
    case 50: return "ESP";
    case 51: return "AH";
    case 58: return "ICMPv6";
    case 60: return "IPv6 destination options";
    case 89: return "OSPF";
    case 132: return "SCTP";
    default: return QStringLiteral("IP protocol %1").arg(protocol);
    }
}

QString etherTypeInfo(uint16_t etherType) {
    if (etherType < 0x0600) {
        return QStringLiteral("IEEE 802.3 frame"); // The field is a length, not a type.
    }
    const QString value =
        QStringLiteral("0x") + QStringLiteral("%1").arg(etherType, 4, 16, QChar('0')).toUpper();
    switch (etherType) {
    case 0x8100:
    case 0x88A8: return QStringLiteral("VLAN tagged (%1)").arg(value);
    case 0x8863:
    case 0x8864: return QStringLiteral("PPPoE (%1)").arg(value);
    case 0x888E: return QStringLiteral("802.1X authentication (%1)").arg(value);
    case 0x88CC: return QStringLiteral("LLDP (%1)").arg(value);
    default: return QStringLiteral("EtherType %1").arg(value);
    }
}

} // namespace

QString packetInfo(const Packet& packet) {
    QString info;
    if (packet.hasTCP) {
        info = tcpInfo(packet);
    } else if (packet.hasUDP) {
        info = udpInfo(packet);
    } else if (packet.hasARP) {
        info = arpInfo(packet.arp);
    } else if (packet.hasIPv4) {
        if (packet.ipv4.protocol == 1 && packet.ipv4.fragmentOffset == 0) {
            info = icmpInfo(packet);
        } else {
            info = ipProtocol(packet.ipv4.protocol);
        }
    } else if (packet.hasIPv6) {
        info = packet.ipv6.nextHeader == 58 ? icmpv6Info(packet) : ipProtocol(packet.ipv6.nextHeader);
    } else if (packet.hasEthernet) {
        info = etherTypeInfo(packet.ethernet.etherType);
    } else {
        info = QStringLiteral("%1 bytes").arg(packet.rawData.size());
    }

    if (packet.hasIPv4 && packet.ipv4.isFragment()) {
        info += QStringLiteral(" (fragment, offset %1%2)")
                    .arg(packet.ipv4.fragmentOffset)
                    .arg(packet.ipv4.moreFragments ? "" : ", last");
    }
    return info;
}
