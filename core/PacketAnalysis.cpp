#include "PacketAnalysis.h"

#include "PacketInfo.h"

#include <QCoreApplication>
#include <QRegularExpression>

#include <algorithm>

QString formatMac(const EthernetHeader::Address& address) {
    QStringList parts;
    for (uint8_t byte : address) {
        parts << QString("%1").arg(byte, 2, 16, QChar('0')).toUpper();
    }
    return parts.join(':');
}

QString formatIPv4(uint32_t address) {
    return QStringLiteral("%1.%2.%3.%4")
        .arg((address >> 24) & 0xFF)
        .arg((address >> 16) & 0xFF)
        .arg((address >> 8) & 0xFF)
        .arg(address & 0xFF);
}

QString formatIPv6(const std::array<uint8_t, 16>& address) {
    QStringList groups;
    for (size_t i = 0; i < address.size(); i += 2) {
        groups << QString("%1%2")
                      .arg(address[i], 2, 16, QChar('0'))
                      .arg(address[i + 1], 2, 16, QChar('0'))
                      .toUpper();
    }
    return groups.join(':');
}

QString sourceAddress(const Packet& packet) {
    if (packet.hasIPv4) {
        return formatIPv4(packet.ipv4.sourceAddress);
    }
    if (packet.hasIPv6) {
        return formatIPv6(packet.ipv6.sourceAddress);
    }
    if (packet.hasARP) {
        return formatIPv4(packet.arp.senderIp);
    }
    if (packet.hasEthernet) {
        return formatMac(packet.ethernet.source);
    }
    return QStringLiteral("-");
}

QString destinationAddress(const Packet& packet) {
    if (packet.hasIPv4) {
        return formatIPv4(packet.ipv4.destinationAddress);
    }
    if (packet.hasIPv6) {
        return formatIPv6(packet.ipv6.destinationAddress);
    }
    if (packet.hasARP) {
        return formatIPv4(packet.arp.targetIp);
    }
    if (packet.hasEthernet) {
        return formatMac(packet.ethernet.destination);
    }
    return QStringLiteral("-");
}

QString protocolName(const Packet& packet) {
    if (packet.hasTCP) {
        return QStringLiteral("TCP");
    }
    if (packet.hasUDP) {
        return QStringLiteral("UDP");
    }
    if (packet.hasARP) {
        return QStringLiteral("ARP");
    }
    if (packet.hasIPv4) {
        return QStringLiteral("IPv4");
    }
    if (packet.hasIPv6) {
        return QStringLiteral("IPv6");
    }
    if (packet.hasEthernet) {
        return QStringLiteral("Ethernet");
    }
    return QStringLiteral("Raw");
}

namespace {

bool isDnsPort(uint16_t port) {
    return port == 53 || port == 5353;
}

bool hasPort(const Packet& packet, uint16_t port) {
    return (packet.hasTCP && (packet.tcp.sourcePort == port || packet.tcp.destinationPort == port)) ||
           (packet.hasUDP && (packet.udp.sourcePort == port || packet.udp.destinationPort == port));
}

// A complete IPv4 address must match exactly, so 192.168.1.1 does not match
// 192.168.1.10. Anything else is a partial address and matches as a substring.
bool addressMatches(const QString& address, const QString& value) {
    static const QRegularExpression completeIPv4(
        QStringLiteral("^\\d{1,3}(\\.\\d{1,3}){3}$"));
    return completeIPv4.match(value).hasMatch() ? address == value : address.contains(value);
}

bool textMatches(const Packet& packet, const QString& text) {
    if (QString::fromStdString(packet.summary()).contains(text, Qt::CaseInsensitive) ||
        packetInfo(packet).contains(text, Qt::CaseInsensitive)) {
        return true;
    }
    QString rawAscii;
    rawAscii.reserve(static_cast<qsizetype>(packet.rawData.size()));
    for (uint8_t byte : packet.rawData) {
        rawAscii += (byte >= 32 && byte <= 126) ? QChar(byte) : QChar('.');
    }
    return rawAscii.contains(text, Qt::CaseInsensitive);
}

bool keywordMatches(const Packet& packet, const QString& keyword, const QString& value) {
    if (keyword == "port") {
        bool ok = false;
        const uint16_t port = value.toUShort(&ok);
        return ok && hasPort(packet, port);
    }
    if (keyword == "contains") {
        return textMatches(packet, value);
    }
    const bool source = keyword != "dst" && addressMatches(sourceAddress(packet).toLower(), value);
    const bool destination =
        keyword != "src" && addressMatches(destinationAddress(packet).toLower(), value);
    return source || destination;
}

bool termMatches(const Packet& packet, const QString& term) {
    if (term == "tcp") return packet.hasTCP;
    if (term == "udp") return packet.hasUDP;
    if (term == "arp") return packet.hasARP;
    if (term == "ipv4") return packet.hasIPv4;
    if (term == "ipv6") return packet.hasIPv6;
    if (term == "icmp") return packet.hasIPv4 && packet.ipv4.protocol == 1;
    if (term == "dns" || term == "mdns") {
        return packet.hasUDP &&
               (isDnsPort(packet.udp.sourcePort) || isDnsPort(packet.udp.destinationPort));
    }
    return protocolName(packet).toLower().contains(term) ||
           sourceAddress(packet).toLower().contains(term) ||
           destinationAddress(packet).toLower().contains(term) || textMatches(packet, term);
}

} // namespace

bool displayFilterMatches(const Packet& packet, const QString& filter) {
    const QString normalized = filter.trimmed().toLower();
    if (normalized.isEmpty()) {
        return true;
    }
    if (normalized.contains(',')) {
        for (const QString& alternative : normalized.split(',', Qt::SkipEmptyParts)) {
            if (displayFilterMatches(packet, alternative)) {
                return true;
            }
        }
        return false;
    }

    static const QRegularExpression whitespace(QStringLiteral("\\s+"));
    static const QStringList keywords{"port", "host", "src", "dst", "contains"};
    const QStringList terms = normalized.split(whitespace, Qt::SkipEmptyParts);
    for (qsizetype i = 0; i < terms.size(); ++i) {
        const QString& term = terms[i];

        // Both "port 443" and "port=443" are accepted.
        const qsizetype equals = term.indexOf('=');
        const QString keyword = equals < 0 ? term : term.left(equals);
        if (keywords.contains(keyword)) {
            if (equals < 0 && i + 1 >= terms.size()) {
                continue; // Incomplete condition: no value yet.
            }
            const QString value = equals < 0 ? terms[++i] : term.mid(equals + 1);
            if (!keywordMatches(packet, keyword, value)) return false;
        } else if (!termMatches(packet, term)) {
            return false;
        }
    }
    return true;
}

namespace {

uint16_t readUint16(const std::vector<uint8_t>& bytes, size_t offset) {
    if (offset + 1 >= bytes.size()) return 0;
    return static_cast<uint16_t>((bytes[offset] << 8) | bytes[offset + 1]);
}

uint32_t readUint32(const std::vector<uint8_t>& bytes, size_t offset) {
    if (offset + 3 >= bytes.size()) return 0;
    return (static_cast<uint32_t>(bytes[offset]) << 24) |
           (static_cast<uint32_t>(bytes[offset + 1]) << 16) |
           (static_cast<uint32_t>(bytes[offset + 2]) << 8) |
           static_cast<uint32_t>(bytes[offset + 3]);
}

// Compression pointers (RFC 1035 4.1.4) are relative to messageStart, not to the frame.
bool readDnsName(const std::vector<uint8_t>& bytes, size_t messageStart, size_t offset,
                 QString& name, size_t& nextOffset) {
    QStringList labels;
    size_t position = offset;
    bool jumped = false;
    nextOffset = offset;
    int steps = 0;

    while (position < bytes.size() && steps++ < 128) {
        const uint8_t length = bytes[position];
        if (length == 0) {
            if (!jumped) nextOffset = position + 1;
            name = labels.join('.');
            return true;
        }
        if ((length & 0xC0) == 0xC0) {
            if (position + 1 >= bytes.size()) return false;
            const size_t pointer = messageStart + (((length & 0x3F) << 8) | bytes[position + 1]);
            if (!jumped) nextOffset = position + 2;
            position = pointer;
            jumped = true;
            continue;
        }
        if ((length & 0xC0) != 0 || position + length >= bytes.size()) {
            return false;
        }
        ++position;
        labels << QString::fromLatin1(
            reinterpret_cast<const char*>(bytes.data() + position), length);
        position += length;
    }
    return false;
}

QString dnsTypeName(uint16_t type) {
    switch (type) {
    case 1: return "A";
    case 2: return "NS";
    case 5: return "CNAME";
    case 6: return "SOA";
    case 12: return "PTR";
    case 15: return "MX";
    case 16: return "TXT";
    case 28: return "AAAA";
    case 33: return "SRV";
    case 41: return "OPT";
    case 47: return "NSEC";
    case 64: return "SVCB";
    case 65: return "HTTPS";
    case 255: return "ANY";
    default: return QStringLiteral("TYPE%1").arg(type);
    }
}

QString dnsRdata(const std::vector<uint8_t>& bytes, size_t messageStart, size_t offset,
                 uint16_t type, uint16_t length) {
    const size_t end = offset + length;
    if (end > bytes.size()) return {};

    if (type == 1 && length == 4) {
        return formatIPv4(readUint32(bytes, offset));
    }
    if (type == 28 && length == 16) {
        std::array<uint8_t, 16> address{};
        std::copy_n(bytes.begin() + offset, address.size(), address.begin());
        return formatIPv6(address);
    }
    if (type == 12 || type == 2 || type == 5) {
        QString name;
        size_t next;
        if (readDnsName(bytes, messageStart, offset, name, next)) return name;
    }
    if (type == 33 && length >= 6) {
        const uint16_t priority = readUint16(bytes, offset);
        const uint16_t weight = readUint16(bytes, offset + 2);
        const uint16_t port = readUint16(bytes, offset + 4);
        QString target;
        size_t next;
        if (readDnsName(bytes, messageStart, offset + 6, target, next)) {
            return QStringLiteral("%1 %2 %3 %4").arg(priority).arg(weight).arg(port).arg(target);
        }
    }
    if (type == 16) {
        QStringList strings;
        size_t position = offset;
        while (position < end) {
            const uint8_t lengthByte = bytes[position++];
            if (position + lengthByte > end) break;
            strings << QString::fromLatin1(
                reinterpret_cast<const char*>(bytes.data() + position), lengthByte);
            position += lengthByte;
        }
        return strings.join(" | ");
    }

    QString hex;
    for (size_t i = offset; i < end; ++i) {
        hex += QString("%1").arg(bytes[i], 2, 16, QChar('0')).toUpper();
    }
    return hex;
}

} // namespace

QStringList parseDnsDetails(const std::vector<uint8_t>& bytes, size_t offset) {
    QStringList lines;
    if (offset + 12 > bytes.size()) return lines;

    const uint16_t flags = readUint16(bytes, offset + 2);
    const uint16_t questionCount = readUint16(bytes, offset + 4);
    const uint16_t answerCount = readUint16(bytes, offset + 6);
    const uint16_t authorityCount = readUint16(bytes, offset + 8);
    const uint16_t additionalCount = readUint16(bytes, offset + 10);
    lines << QCoreApplication::translate("MainWindow", "DNS flags: 0x%1")
                 .arg(flags, 4, 16, QChar('0')).toUpper()
          << QCoreApplication::translate("MainWindow", "Questions: %1, Answers: %2, Authority: %3, Additional: %4")
                 .arg(questionCount).arg(answerCount).arg(authorityCount).arg(additionalCount);

    size_t position = offset + 12;
    for (uint16_t i = 0; i < questionCount; ++i) {
        QString name;
        size_t next;
        if (!readDnsName(bytes, offset, position, name, next)) break;
        position = next;
        if (position + 4 > bytes.size()) break;
        const uint16_t type = readUint16(bytes, position);
        const uint16_t klass = readUint16(bytes, position + 2);
        lines << QCoreApplication::translate("MainWindow", "Question: %1 %2 class=%3")
                     .arg(name).arg(dnsTypeName(type)).arg(klass);
        position += 4;
    }

    const auto parseSection = [&](uint16_t count, const QString& section) {
        for (uint16_t i = 0; i < count; ++i) {
            QString name;
            size_t next;
            if (!readDnsName(bytes, offset, position, name, next)) return;
            position = next;
            if (position + 10 > bytes.size()) return;
            const uint16_t type = readUint16(bytes, position);
            const uint16_t klass = readUint16(bytes, position + 2);
            const uint32_t ttl = readUint32(bytes, position + 4);
            const uint16_t length = readUint16(bytes, position + 8);
            position += 10;
            const QString rdata = dnsRdata(bytes, offset, position, type, length);
            lines << QCoreApplication::translate("MainWindow", "%1: %2 %3 ttl=%4 %5")
                         .arg(section).arg(name).arg(dnsTypeName(type)).arg(ttl).arg(rdata);
            position += length;
        }
    };

    parseSection(answerCount, QCoreApplication::translate("MainWindow", "Answer"));
    parseSection(authorityCount, QCoreApplication::translate("MainWindow", "Authority"));
    parseSection(additionalCount, QCoreApplication::translate("MainWindow", "Additional"));
    return lines;
}

QString dnsInfo(const std::vector<uint8_t>& bytes, size_t offset) {
    if (offset + 12 > bytes.size()) return {};
    const uint16_t flags = readUint16(bytes, offset + 2);
    const uint16_t questionCount = readUint16(bytes, offset + 4);
    const uint16_t answerCount = readUint16(bytes, offset + 6);
    const bool isResponse = (flags & 0x8000) != 0;

    // "A example.com" for the first question or, as mDNS responses have none, answer.
    QString subject;
    const auto describe = [](uint16_t type, const QString& name) {
        return dnsTypeName(type) + ' ' + (name.isEmpty() ? QStringLiteral(".") : name);
    };

    size_t position = offset + 12;
    for (uint16_t i = 0; i < questionCount; ++i) {
        QString name;
        size_t next;
        if (!readDnsName(bytes, offset, position, name, next) || next + 4 > bytes.size()) return {};
        if (i == 0) subject = describe(readUint16(bytes, next), name);
        position = next + 4;
    }
    if (questionCount > 1) subject += QStringLiteral(" (+%1 more)").arg(questionCount - 1);

    constexpr int maxValues = 3;
    QStringList values;
    int hiddenValues = 0;
    for (uint16_t i = 0; isResponse && i < answerCount; ++i) {
        QString name;
        size_t next;
        if (!readDnsName(bytes, offset, position, name, next) || next + 10 > bytes.size()) break;
        const uint16_t type = readUint16(bytes, next);
        const uint16_t length = readUint16(bytes, next + 8);
        if (subject.isEmpty()) subject = describe(type, name);
        // Only the types whose value is an address or a name are readable here.
        const bool readable = type == 1 || type == 2 || type == 5 || type == 12 || type == 28 || type == 33;
        const QString value = readable ? dnsRdata(bytes, offset, next + 10, type, length) : QString();
        if (!value.isEmpty()) {
            values.size() < maxValues ? void(values << value) : void(++hiddenValues);
        }
        position = next + 10 + length;
    }

    QString info = isResponse ? QStringLiteral("response") : QStringLiteral("query");
    if (!subject.isEmpty()) info += ' ' + subject;
    if (!values.isEmpty()) info += QStringLiteral(" → ") + values.join(", ");
    if (hiddenValues > 0) info += QStringLiteral(" (+%1 more)").arg(hiddenValues);
    if (isResponse) {
        switch (flags & 0x0F) {
        case 0: break;
        case 2: info += QStringLiteral(" [server failure]"); break;
        case 3: info += QStringLiteral(" [no such name]"); break;
        case 5: info += QStringLiteral(" [refused]"); break;
        default: info += QStringLiteral(" [error %1]").arg(flags & 0x0F); break;
        }
    }
    // Names come from the network and must not break the line or an exported file.
    for (QChar& character : info) {
        if (!character.isPrint()) character = '.';
    }
    return info;
}

size_t udpPayloadOffset(const Packet& packet) {
    return packet.hasUDP ? packet.transportOffset() + UDPHeader::SIZE : 0;
}

std::vector<uint8_t> tcpPayload(const Packet& packet) {
    if (!packet.hasTCP) return {};
    const size_t begin = packet.transportOffset() + packet.tcp.dataOffset * 4;
    const size_t end = packet.networkEnd();
    if (begin >= end) return {};
    return std::vector<uint8_t>(packet.rawData.begin() + begin, packet.rawData.begin() + end);
}

uint32_t pcapFileLinkType(int linkType) {
    // DLT_RAW differs between platforms; files always use LINKTYPE_RAW (101).
    return LinkType::isRawIp(linkType) ? 101u : static_cast<uint32_t>(linkType);
}
