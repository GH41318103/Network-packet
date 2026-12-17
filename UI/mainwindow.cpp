#include "mainwindow.h"
#include "ui_mainwindow.h"

#include "PcapCapture.h"

#include <QAbstractItemView>
#include <QApplication>
#include <QClipboard>
#include <QColor>
#include <QCoreApplication>
#include <QDataStream>
#include <QDateTime>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFile>
#include <QFileDialog>
#include <QFormLayout>
#include <QHeaderView>
#include <QItemSelectionModel>
#include <QMetaType>
#include <QMenu>
#include <QMessageBox>
#include <QPalette>
#include <QPushButton>
#include <QSettings>
#include <QRegularExpression>
#include <QSortFilterProxyModel>
#include <QSpinBox>
#include <QStyle>
#include <QCheckBox>
#include <QComboBox>
#include <QTextCharFormat>
#include <QTextBlock>
#include <QTextCursor>
#include <QTextEdit>
#include <QTextStream>
#include <QTreeWidget>
#include <QTableView>
#include <QTimer>
#include <QThread>
#include <QEvent>

#include <atomic>
#include <algorithm>
#include <map>
#include <mutex>
#include <set>
#include <utility>

Q_DECLARE_METATYPE(PcapCapture::CapturedPacket)

namespace {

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

QString formatTime(const PcapCapture::CapturedPacket& packet) {
    const qint64 milliseconds = packet.timestampSeconds * 1000 +
                                packet.timestampMicroseconds / 1000;
    return QDateTime::fromMSecsSinceEpoch(milliseconds).toString(QStringLiteral("HH:mm:ss.zzz"));
}

QString formatDetail(const PcapCapture::CapturedPacket& capturedPacket) {
    const Packet& packet = capturedPacket.packet;
    QStringList lines;
    lines << QCoreApplication::translate("MainWindow", "Frame")
          << QCoreApplication::translate("MainWindow", "  Captured length: %1")
                 .arg(capturedPacket.capturedLength)
          << QCoreApplication::translate("MainWindow", "  Original length: %1")
                 .arg(capturedPacket.originalLength);

    if (packet.hasEthernet) {
        lines << QCoreApplication::translate("MainWindow", "Ethernet")
              << QStringLiteral("  %1").arg(QString::fromStdString(packet.ethernet.toString()));
    }
    if (packet.hasIPv4) {
        lines << QCoreApplication::translate("MainWindow", "IPv4")
              << QStringLiteral("  %1").arg(QString::fromStdString(packet.ipv4.toString()));
    }
    if (packet.hasIPv6) {
        lines << QCoreApplication::translate("MainWindow", "IPv6")
              << QStringLiteral("  %1").arg(QString::fromStdString(packet.ipv6.toString()));
    }
    if (packet.hasARP) {
        lines << QCoreApplication::translate("MainWindow", "ARP")
              << QStringLiteral("  %1").arg(QString::fromStdString(packet.arp.toString()));
    }
    if (packet.hasTCP) {
        lines << QCoreApplication::translate("MainWindow", "TCP")
              << QStringLiteral("  %1").arg(QString::fromStdString(packet.tcp.toString()));
    }
    if (packet.hasUDP) {
        lines << QCoreApplication::translate("MainWindow", "UDP")
              << QStringLiteral("  %1").arg(QString::fromStdString(packet.udp.toString()));
    }

    return lines.join('\n');
}

QString formatHex(const std::vector<uint8_t>& bytes) {
    QStringList lines;
    for (size_t offset = 0; offset < bytes.size(); offset += 16) {
        QString hex;
        QString ascii;
        for (size_t i = 0; i < 16; ++i) {
            const size_t index = offset + i;
            if (i == 8) {
                hex += ' ';
            }
            if (index < bytes.size()) {
                hex += QString("%1 ").arg(bytes[index], 2, 16, QChar('0')).toUpper();
                const uint8_t byte = bytes[index];
                ascii += (byte >= 32 && byte <= 126) ? QChar(byte) : QChar('.');
            } else {
                hex += QStringLiteral("   ");
                ascii += ' ';
            }
        }
        lines << QStringLiteral("%1  %2  %3")
                     .arg(offset, 4, 16, QChar('0'))
                     .arg(hex, -49)
                     .arg(ascii);
    }
    return lines.join('\n');
}

QString filterExpression(const QString& protocol) {
    if (protocol == QStringLiteral("TCP")) {
        return QStringLiteral("tcp");
    }
    if (protocol == QStringLiteral("UDP")) {
        return QStringLiteral("udp");
    }
    if (protocol == QStringLiteral("IPv4")) {
        return QStringLiteral("ip");
    }
    if (protocol == QStringLiteral("IPv6")) {
        return QStringLiteral("ip6");
    }
    if (protocol == QStringLiteral("ARP")) {
        return QStringLiteral("arp");
    }
    if (protocol == QStringLiteral("ICMP")) {
        return QStringLiteral("icmp");
    }
    if (protocol == QStringLiteral("ICMPv6")) {
        return QStringLiteral("icmp6");
    }
    return {};
}

bool displayFilterMatches(const PcapCapture::CapturedPacket& packet, const QString& filter) {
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

    const Packet& parsed = packet.packet;
    const QString source = sourceAddress(parsed).toLower();
    const QString destination = destinationAddress(parsed).toLower();
    const QString summary = QString::fromStdString(parsed.summary()).toLower();
    const QString protocol = protocolName(parsed).toLower();
    QString rawAscii;
    for (uint8_t byte : parsed.rawData) {
        rawAscii += (byte >= 32 && byte <= 126) ? QChar(byte) : QChar('.');
    }
    const QString searchable = summary + " " + rawAscii.toLower();

    for (const QString& term : normalized.split(QRegularExpression("\\s+"), Qt::SkipEmptyParts)) {
        if (term == "tcp" && !parsed.hasTCP) return false;
        if (term == "udp" && !parsed.hasUDP) return false;
        if (term == "arp" && !parsed.hasARP) return false;
        if (term == "ipv4" && !parsed.hasIPv4) return false;
        if (term == "ipv6" && !parsed.hasIPv6) return false;
        if (term == "icmp" && !(parsed.hasIPv4 && parsed.ipv4.protocol == 1)) return false;
        if ((term == "dns" || term == "mdns") &&
            !(parsed.hasUDP && (parsed.udp.sourcePort == 53 || parsed.udp.destinationPort == 53 ||
                                parsed.udp.sourcePort == 5353 || parsed.udp.destinationPort == 5353))) {
            return false;
        }
        if (term == "port") continue;
        if (term == "host") continue;
        if (term == "src") continue;
        if (term == "dst") continue;
        if (term == "contains") continue;
        if (term.startsWith("port=")) {
            const int port = term.mid(5).toInt();
            if (!((parsed.hasTCP && (parsed.tcp.sourcePort == port || parsed.tcp.destinationPort == port)) ||
                  (parsed.hasUDP && (parsed.udp.sourcePort == port || parsed.udp.destinationPort == port)))) {
                return false;
            }
        } else if (term.startsWith("host=")) {
            const QString value = term.mid(5);
            if (!source.contains(value) && !destination.contains(value)) return false;
        } else if (term.startsWith("src=")) {
            if (!source.contains(term.mid(4))) return false;
        } else if (term.startsWith("dst=")) {
            if (!destination.contains(term.mid(4))) return false;
        } else if (term.startsWith("contains=")) {
            if (!searchable.contains(term.mid(9))) return false;
        } else if (!protocol.contains(term) && !source.contains(term) &&
                   !destination.contains(term) && !searchable.contains(term)) {
            return false;
        }
    }

    return true;
}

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

bool readDnsName(const std::vector<uint8_t>& bytes, size_t offset,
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
            const size_t pointer = ((length & 0x3F) << 8) | bytes[position + 1];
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
    case 12: return "PTR";
    case 16: return "TXT";
    case 28: return "AAAA";
    case 33: return "SRV";
    case 255: return "ANY";
    default: return QStringLiteral("TYPE%1").arg(type);
    }
}

QString dnsRdata(const std::vector<uint8_t>& bytes, size_t offset,
                 uint16_t type, uint16_t length) {
    const size_t end = offset + length;
    if (end > bytes.size()) return {};

    if (type == 1 && length == 4) {
        return formatIPv4(readUint32(bytes, offset));
    }
    if (type == 12 || type == 2 || type == 5) {
        QString name;
        size_t next;
        if (readDnsName(bytes, offset, name, next)) return name;
    }
    if (type == 33 && length >= 6) {
        const uint16_t priority = readUint16(bytes, offset);
        const uint16_t weight = readUint16(bytes, offset + 2);
        const uint16_t port = readUint16(bytes, offset + 4);
        QString target;
        size_t next;
        if (readDnsName(bytes, offset + 6, target, next)) {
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
        if (!readDnsName(bytes, position, name, next)) break;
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
            if (!readDnsName(bytes, position, name, next)) return;
            position = next;
            if (position + 10 > bytes.size()) return;
            const uint16_t type = readUint16(bytes, position);
            const uint16_t klass = readUint16(bytes, position + 2);
            const uint32_t ttl = readUint32(bytes, position + 4);
            const uint16_t length = readUint16(bytes, position + 8);
            position += 10;
            const QString rdata = dnsRdata(bytes, position, type, length);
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

size_t udpPayloadOffset(const Packet& packet) {
    if (packet.hasIPv4) {
        return EthernetHeader::SIZE + packet.ipv4.headerLength() + 8;
    }
    if (packet.hasIPv6) {
        return EthernetHeader::SIZE + IPv6Header::SIZE + 8;
    }
    return 0;
}

void addDetailItem(QTreeWidgetItem* parent, const QString& field,
                   const QString& value, size_t offset, size_t length) {
    auto* item = new QTreeWidgetItem(parent);
    item->setText(0, field);
    item->setText(1, value);
    item->setData(0, Qt::UserRole, static_cast<qulonglong>(offset));
    item->setData(0, Qt::UserRole + 1, static_cast<qulonglong>(length));
}

void populateDetailTree(QTreeWidget* tree, const PcapCapture::CapturedPacket& captured) {
    tree->clear();
    const Packet& packet = captured.packet;

    auto* frame = new QTreeWidgetItem(tree);
    frame->setText(0, QCoreApplication::translate("MainWindow", "Frame"));
    frame->setText(1, QStringLiteral("%1 bytes").arg(captured.capturedLength));
    addDetailItem(frame, QCoreApplication::translate("MainWindow", "Captured length"),
                  QString::number(captured.capturedLength), 0, captured.capturedLength);
    addDetailItem(frame, QCoreApplication::translate("MainWindow", "Original length"),
                  QString::number(captured.originalLength), 0, captured.capturedLength);

    if (packet.hasEthernet) {
        auto* ethernet = new QTreeWidgetItem(tree);
        ethernet->setText(0, QCoreApplication::translate("MainWindow", "Ethernet"));
        addDetailItem(ethernet, QCoreApplication::translate("MainWindow", "Destination"), formatMac(packet.ethernet.destination), 0, 6);
        addDetailItem(ethernet, QCoreApplication::translate("MainWindow", "Source"), formatMac(packet.ethernet.source), 6, 6);
        addDetailItem(ethernet, QCoreApplication::translate("MainWindow", "EtherType"),
                      QStringLiteral("0x%1").arg(packet.ethernet.etherType, 4, 16, QChar('0')).toUpper(),
                      12, 2);
    }

    if (packet.hasIPv4) {
        auto* ipv4 = new QTreeWidgetItem(tree);
        ipv4->setText(0, QCoreApplication::translate("MainWindow", "IPv4"));
        addDetailItem(ipv4, QCoreApplication::translate("MainWindow", "Source"), formatIPv4(packet.ipv4.sourceAddress), 26, 4);
        addDetailItem(ipv4, QCoreApplication::translate("MainWindow", "Destination"), formatIPv4(packet.ipv4.destinationAddress), 30, 4);
        addDetailItem(ipv4, QCoreApplication::translate("MainWindow", "TTL"), QString::number(packet.ipv4.ttl), 22, 1);
        addDetailItem(ipv4, QCoreApplication::translate("MainWindow", "Protocol"), QString::number(packet.ipv4.protocol), 23, 1);
    }

    if (packet.hasIPv6) {
        auto* ipv6 = new QTreeWidgetItem(tree);
        ipv6->setText(0, QCoreApplication::translate("MainWindow", "IPv6"));
        addDetailItem(ipv6, QCoreApplication::translate("MainWindow", "Source"), formatIPv6(packet.ipv6.sourceAddress), 22, 16);
        addDetailItem(ipv6, QCoreApplication::translate("MainWindow", "Destination"), formatIPv6(packet.ipv6.destinationAddress), 38, 16);
        addDetailItem(ipv6, QCoreApplication::translate("MainWindow", "Next header"), QString::number(packet.ipv6.nextHeader), 20, 1);
    }

    if (packet.hasTCP) {
        const size_t tcpOffset = packet.hasIPv4
                                     ? EthernetHeader::SIZE + packet.ipv4.headerLength()
                                     : EthernetHeader::SIZE + IPv6Header::SIZE;
        auto* tcp = new QTreeWidgetItem(tree);
        tcp->setText(0, QCoreApplication::translate("MainWindow", "TCP"));
        addDetailItem(tcp, QCoreApplication::translate("MainWindow", "Source port"), QString::number(packet.tcp.sourcePort), tcpOffset, 2);
        addDetailItem(tcp, QCoreApplication::translate("MainWindow", "Destination port"), QString::number(packet.tcp.destinationPort), tcpOffset + 2, 2);
        addDetailItem(tcp, QCoreApplication::translate("MainWindow", "Sequence"), QString::number(packet.tcp.sequenceNumber), tcpOffset + 4, 4);
        addDetailItem(tcp, QCoreApplication::translate("MainWindow", "Acknowledgement"), QString::number(packet.tcp.acknowledgementNumber), tcpOffset + 8, 4);
        addDetailItem(tcp, QCoreApplication::translate("MainWindow", "Flags"), QStringLiteral("0x%1").arg(packet.tcp.flags, 3, 16, QChar('0')).toUpper(),
                      tcpOffset + 12, 2);
    }

    if (packet.hasUDP) {
        const size_t udpOffset = packet.hasIPv4
                                     ? EthernetHeader::SIZE + packet.ipv4.headerLength()
                                     : EthernetHeader::SIZE + IPv6Header::SIZE;
        auto* udp = new QTreeWidgetItem(tree);
        udp->setText(0, QCoreApplication::translate("MainWindow", "UDP"));
        addDetailItem(udp, QCoreApplication::translate("MainWindow", "Source port"), QString::number(packet.udp.sourcePort), udpOffset, 2);
        addDetailItem(udp, QCoreApplication::translate("MainWindow", "Destination port"), QString::number(packet.udp.destinationPort), udpOffset + 2, 2);
        addDetailItem(udp, QCoreApplication::translate("MainWindow", "Length"), QString::number(packet.udp.length), udpOffset + 4, 2);

        if (packet.udp.sourcePort == 5353 || packet.udp.destinationPort == 5353 ||
            packet.udp.sourcePort == 53 || packet.udp.destinationPort == 53) {
            auto* dns = new QTreeWidgetItem(tree);
            dns->setText(0, QCoreApplication::translate("MainWindow", "DNS/mDNS"));
            const size_t payloadOffset = udpPayloadOffset(packet);
            const QStringList dnsLines = parseDnsDetails(packet.rawData, payloadOffset);
            for (const QString& line : dnsLines) {
                addDetailItem(dns, QCoreApplication::translate("MainWindow", "Record"), line, payloadOffset, 1);
            }
        }
    }

    if (packet.hasARP) {
        auto* arp = new QTreeWidgetItem(tree);
        arp->setText(0, QCoreApplication::translate("MainWindow", "ARP"));
        addDetailItem(arp, QCoreApplication::translate("MainWindow", "Operation"), QString::number(packet.arp.opcode), 20, 2);
        addDetailItem(arp, QCoreApplication::translate("MainWindow", "Sender IP"), formatIPv4(packet.arp.senderIp), 28, 4);
        addDetailItem(arp, QCoreApplication::translate("MainWindow", "Target IP"), formatIPv4(packet.arp.targetIp), 38, 4);
    }

    tree->expandAll();
}

QString csvEscape(const QString& value) {
    QString escaped = value;
    escaped.replace("\"", "\"\"");
    if (escaped.contains(',') || escaped.contains('"') || escaped.contains('\n')) {
        return "\"" + escaped + "\"";
    }
    return escaped;
}

std::vector<uint8_t> tcpPayload(const Packet& packet) {
    if (!packet.hasTCP) return {};
    size_t offset = 0;
    if (packet.hasIPv4) {
        offset = EthernetHeader::SIZE + packet.ipv4.headerLength();
    } else if (packet.hasIPv6) {
        offset = EthernetHeader::SIZE + IPv6Header::SIZE;
    } else {
        return {};
    }
    offset += packet.tcp.dataOffset * 4;
    if (offset >= packet.rawData.size()) return {};
    return std::vector<uint8_t>(packet.rawData.begin() + offset, packet.rawData.end());
}

QString followStreamText(const std::vector<PcapCapture::CapturedPacket>& records,
                         const PcapCapture::CapturedPacket& selected) {
    if (!selected.packet.hasTCP) {
        return QCoreApplication::translate("MainWindow", "Selected packet does not contain TCP.");
    }

    const QString selectedSource = sourceAddress(selected.packet);
    const QString selectedDestination = destinationAddress(selected.packet);
    const uint16_t selectedSourcePort = selected.packet.tcp.sourcePort;
    const uint16_t selectedDestinationPort = selected.packet.tcp.destinationPort;

    struct Segment {
        uint32_t sequence;
        QString direction;
        std::vector<uint8_t> payload;
    };
    std::vector<Segment> segments;

    for (const PcapCapture::CapturedPacket& packet : records) {
        if (!packet.packet.hasTCP) continue;
        const QString source = sourceAddress(packet.packet);
        const QString destination = destinationAddress(packet.packet);
        const uint16_t sourcePort = packet.packet.tcp.sourcePort;
        const uint16_t destinationPort = packet.packet.tcp.destinationPort;
        const bool forward = source == selectedSource && destination == selectedDestination &&
                             sourcePort == selectedSourcePort &&
                             destinationPort == selectedDestinationPort;
        const bool reverse = source == selectedDestination && destination == selectedSource &&
                             sourcePort == selectedDestinationPort &&
                             destinationPort == selectedSourcePort;
        if (!forward && !reverse) continue;

        Segment segment;
        segment.sequence = packet.packet.tcp.sequenceNumber;
        segment.direction = forward ? "A → B" : "B → A";
        segment.payload = tcpPayload(packet.packet);
        if (!segment.payload.empty()) segments.push_back(std::move(segment));
    }

    std::sort(segments.begin(), segments.end(), [](const Segment& left, const Segment& right) {
        if (left.direction != right.direction) return left.direction < right.direction;
        return left.sequence < right.sequence;
    });

    QStringList lines;
    for (const Segment& segment : segments) {
        lines << segment.direction
              << QString::fromLatin1(
                     reinterpret_cast<const char*>(segment.payload.data()),
                     static_cast<int>(segment.payload.size()));
    }
    return lines.join('\n');
}

} // namespace

class PacketTableModel final : public QAbstractTableModel {
public:
    PacketTableModel(std::vector<PcapCapture::CapturedPacket>* records,
                     QSet<int>* bookmarks,
                     QObject* parent = nullptr)
        : QAbstractTableModel(parent), records(records), bookmarks(bookmarks) {}

    int rowCount(const QModelIndex& parent = {}) const override {
        return parent.isValid() ? 0 : static_cast<int>(records->size());
    }

    int columnCount(const QModelIndex& parent = {}) const override {
        return parent.isValid() ? 0 : 7;
    }

    QVariant data(const QModelIndex& index, int role = Qt::DisplayRole) const override {
        if (!index.isValid() || index.row() < 0 ||
            index.row() >= static_cast<int>(records->size())) {
            return {};
        }

        const PcapCapture::CapturedPacket& packet = (*records)[index.row()];
        if (role == Qt::UserRole) {
            return index.row();
        }
        if (role == Qt::ToolTipRole) {
            return QString::fromStdString(packet.packet.summary());
        }
        if (role == Qt::DecorationRole && index.column() == 0 &&
            bookmarks->contains(index.row())) {
            return QApplication::style()->standardIcon(QStyle::SP_DialogYesButton);
        }
        if (role == Qt::BackgroundRole) {
            const QString protocol = protocolName(packet.packet);
            const bool darkTheme =
                QApplication::palette().color(QPalette::Window).lightness() < 128;
            if (darkTheme) {
                if (protocol == "TCP") return QColor(35, 70, 90);
                if (protocol == "UDP") return QColor(35, 75, 55);
                if (protocol == "ARP") return QColor(90, 65, 35);
                if (protocol == "IPv6") return QColor(65, 45, 85);
                return QColor(55, 55, 55);
            }
            if (protocol == "TCP") return QColor(220, 239, 249);
            if (protocol == "UDP") return QColor(222, 243, 229);
            if (protocol == "ARP") return QColor(250, 237, 215);
            if (protocol == "IPv6") return QColor(239, 230, 250);
            return QColor(245, 245, 245);
        }
        if (role == Qt::ForegroundRole &&
            QApplication::palette().color(QPalette::Window).lightness() >= 128) {
            return QColor(35, 35, 35);
        }
        if (role != Qt::DisplayRole) {
            return {};
        }

        switch (index.column()) {
        case 0: return index.row() + 1;
        case 1: return formatTime(packet);
        case 2: return sourceAddress(packet.packet);
        case 3: return destinationAddress(packet.packet);
        case 4: return protocolName(packet.packet);
        case 5: return packet.capturedLength;
        case 6: return QString::fromStdString(packet.packet.summary());
        default: return {};
        }
    }

    QVariant headerData(int section, Qt::Orientation orientation,
                        int role = Qt::DisplayRole) const override {
        if (role != Qt::DisplayRole || orientation != Qt::Horizontal) {
            return {};
        }
        const QStringList headers{
            QCoreApplication::translate("MainWindow", "No."),
            QCoreApplication::translate("MainWindow", "Time"),
            QCoreApplication::translate("MainWindow", "Source"),
            QCoreApplication::translate("MainWindow", "Destination"),
            QCoreApplication::translate("MainWindow", "Protocol"),
            QCoreApplication::translate("MainWindow", "Length"),
            QCoreApplication::translate("MainWindow", "Info")};
        return section >= 0 && section < headers.size() ? headers[section] : QVariant{};
    }

    void retranslateHeaders() {
        emit headerDataChanged(Qt::Horizontal, 0, columnCount() - 1);
    }

    void refreshAppearance() {
        if (records->empty()) {
            return;
        }
        emit dataChanged(index(0, 0), index(static_cast<int>(records->size()) - 1, columnCount() - 1),
                         {Qt::BackgroundRole, Qt::ForegroundRole});
    }

    void appendPacket(const PcapCapture::CapturedPacket& packet) {
        const int row = static_cast<int>(records->size());
        beginInsertRows({}, row, row);
        records->push_back(packet);
        endInsertRows();
    }

    void clear() {
        if (records->empty()) {
            return;
        }
        beginResetModel();
        records->clear();
        bookmarks->clear();
        endResetModel();
    }

    void bookmarkChanged(int packetIndex) {
        const QModelIndex cell = index(packetIndex, 0);
        emit dataChanged(cell, cell, {Qt::DecorationRole});
    }

private:
    std::vector<PcapCapture::CapturedPacket>* records;
    QSet<int>* bookmarks;
};

class PacketSortProxyModel final : public QSortFilterProxyModel {
public:
    PacketSortProxyModel(std::vector<PcapCapture::CapturedPacket>* records,
                         QObject* parent = nullptr)
        : QSortFilterProxyModel(parent), records(records) {}

    void setFilterText(const QString& text) {
        filterText = text.trimmed();
        invalidateFilter();
    }

protected:
    bool filterAcceptsRow(int sourceRow, const QModelIndex&) const override {
        if (filterText.isEmpty()) {
            return true;
        }
        if (sourceRow < 0 || sourceRow >= static_cast<int>(records->size())) {
            return false;
        }
        return displayFilterMatches((*records)[sourceRow], filterText);
    }

    bool lessThan(const QModelIndex& left, const QModelIndex& right) const override {
        if (left.column() == 0 || left.column() == 5) {
            return left.data(Qt::DisplayRole).toLongLong() <
                   right.data(Qt::DisplayRole).toLongLong();
        }
        return left.data(Qt::DisplayRole).toString() <
               right.data(Qt::DisplayRole).toString();
    }

private:
    std::vector<PcapCapture::CapturedPacket>* records;
    QString filterText;
};

class CaptureWorker final : public QThread {
    Q_OBJECT

public:
    CaptureWorker(QString deviceName, int packetCount, QString filterExpression, QObject* parent = nullptr)
        : QThread(parent),
          deviceName(std::move(deviceName)),
          packetCount(packetCount),
          filterExpression(std::move(filterExpression)) {}

    void requestStop() {
        stopRequested.store(true);
        std::lock_guard<std::mutex> lock(captureMutex);
        if (capturePointer) {
            capturePointer->stopCapture();
        }
    }

    bool isStopRequested() const {
        return stopRequested.load();
    }

signals:
    void output(const QString& text);
    void packetCaptured(PcapCapture::CapturedPacket packet);
    void captureStats(int received, int dropped, int interfaceDropped);

protected:
    void run() override {
        PcapCapture capture;
        capture.setPacketCallback([this](const PcapCapture::CapturedPacket& packet) {
            emit packetCaptured(packet);
        });

        {
            std::lock_guard<std::mutex> lock(captureMutex);
            capturePointer = &capture;
        }

        if (!capture.openDevice(deviceName.toStdString(), filterExpression.toStdString())) {
            emit output(QCoreApplication::translate("MainWindow", "ERROR: ") +
                        QString::fromStdString(capture.lastError()));
        } else {
            if (stopRequested.load()) {
                capture.stopCapture();
            }
            if (!capture.capture(packetCount)) {
                emit output(QCoreApplication::translate("MainWindow", "ERROR: ") +
                            QString::fromStdString(capture.lastError()));
            } else if (capture.isStopRequested()) {
                emit output(QCoreApplication::translate("MainWindow", "Capture stopped."));
            }

            const PcapCapture::CaptureStats stats = capture.captureStats();
            emit captureStats(stats.received, stats.dropped, stats.interfaceDropped);
        }

        {
            std::lock_guard<std::mutex> lock(captureMutex);
            capturePointer = nullptr;
        }
    }

private:
    QString deviceName;
    int packetCount;
    QString filterExpression;
    std::atomic_bool stopRequested{false};
    std::mutex captureMutex;
    PcapCapture* capturePointer = nullptr;
};

MainWindow::MainWindow(QWidget* parent)
    : QMainWindow(parent), ui(new Ui::MainWindow) {
    qRegisterMetaType<PcapCapture::CapturedPacket>("PcapCaptureCapturedPacket");

    QSettings settings(QStringLiteral("NetworkPacket"), QStringLiteral("PacketCaptureAnalyzer"));
    const bool useTraditionalChinese =
        settings.value(QStringLiteral("ui/language"), QStringLiteral("en")).toString() ==
        QStringLiteral("zh_TW");
    applyTheme(settings.value(QStringLiteral("ui/theme"), QStringLiteral("dark")).toString());

    ui->setupUi(this);
    for (int index = 0; index < ui->protocolFilterComboBox->count(); ++index) {
        ui->protocolFilterComboBox->setItemData(index, ui->protocolFilterComboBox->itemText(index));
    }
    if (useTraditionalChinese) {
        if (translator.load(QStringLiteral(":/i18n/PacketCaptureAnalyzer_zh_TW.qm"))) {
            QApplication::installTranslator(&translator);
            translatorInstalled = true;
        } else {
            qWarning("Unable to load Traditional Chinese translations.");
        }
    }

    packetTableModel = new PacketTableModel(&packetRecords, &bookmarkedPackets, this);
    packetProxyModel = new PacketSortProxyModel(&packetRecords, this);
    packetProxyModel->setSourceModel(packetTableModel);
    packetProxyModel->setDynamicSortFilter(true);
    ui->packetTableView->setModel(packetProxyModel);
    ui->packetTableView->setSelectionBehavior(QAbstractItemView::SelectRows);
    ui->packetTableView->setSelectionMode(QAbstractItemView::SingleSelection);
    ui->packetTableView->setEditTriggers(QAbstractItemView::NoEditTriggers);
    ui->packetTableView->setSortingEnabled(true);
    ui->packetTableView->setAlternatingRowColors(true);
    ui->packetTableView->setWordWrap(false);
    ui->packetTableView->verticalHeader()->setVisible(false);
    ui->packetTableView->horizontalHeader()->setStretchLastSection(true);
    ui->packetTableView->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    ui->packetTableView->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    ui->packetTableView->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    ui->packetTableView->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    ui->packetTableView->horizontalHeader()->setSectionResizeMode(4, QHeaderView::ResizeToContents);
    ui->packetTableView->horizontalHeader()->setSectionResizeMode(5, QHeaderView::ResizeToContents);
    ui->packetTableView->horizontalHeader()->setSectionResizeMode(6, QHeaderView::Stretch);
    ui->packetTableView->setContextMenuPolicy(Qt::CustomContextMenu);

    ui->mainVerticalLayout->setStretch(0, 0);
    ui->mainVerticalLayout->setStretch(1, 0);
    ui->mainVerticalLayout->setStretch(2, 1);
    ui->captureSettingsGroupBox->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Maximum);
    ui->captureSettingsGroupBox->setMaximumHeight(180);
    ui->outputGroupBox->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Expanding);
    ui->packetSplitter->setStretchFactor(0, 3);
    ui->packetSplitter->setStretchFactor(1, 2);
    ui->packetSplitter->setSizes({900, 300});

    connect(ui->refreshDevicesButton, &QPushButton::clicked, this, &MainWindow::refreshDevices);
    connect(ui->startCaptureButton, &QPushButton::clicked, this, &MainWindow::toggleCapture);
    connect(ui->settingsButton, &QPushButton::clicked, this, &MainWindow::openSettings);
    connect(ui->saveLogButton, &QPushButton::clicked, this, &MainWindow::saveLog);
    connect(ui->savePcapButton, &QPushButton::clicked, this, &MainWindow::savePcap);
    connect(ui->saveCsvButton, &QPushButton::clicked, this, &MainWindow::saveCsv);
    connect(ui->followStreamButton, &QPushButton::clicked, this, &MainWindow::followStream);
    connect(ui->bookmarkButton, &QPushButton::clicked, this, &MainWindow::toggleBookmark);
    connect(ui->applyDisplayFilterButton, &QPushButton::clicked,
            this, &MainWindow::applyDisplayFilter);
    connect(ui->displayFilterLineEdit, &QLineEdit::returnPressed,
            this, &MainWindow::applyDisplayFilter);
    connect(ui->findNextButton, &QPushButton::clicked, this, &MainWindow::findNext);
    connect(ui->searchLineEdit, &QLineEdit::returnPressed, this, &MainWindow::findNext);
    connect(ui->packetTableView->selectionModel(), &QItemSelectionModel::currentChanged,
            this, &MainWindow::showPacketDetails);
    connect(ui->packetTableView, &QWidget::customContextMenuRequested,
            this, &MainWindow::showContextMenu);
    connect(ui->detailTreeWidget, &QTreeWidget::currentItemChanged,
            this, [this](QTreeWidgetItem* current, QTreeWidgetItem*) {
                if (current) {
                    highlightHexRange();
                }
            });
    connect(ui->clearOutputButton, &QPushButton::clicked, this, [this]() {
        packetTableModel->clear();
        ui->detailTreeWidget->clear();
        ui->hexTextEdit->clear();
        ui->streamTextEdit->clear();
        ui->captureProgressBar->setValue(0);
        capturedPacketsReceived = 0;
        capturedPacketsDropped = 0;
        updateStats();
    });

    elapsedTimer = new QTimer(this);
    connect(elapsedTimer, &QTimer::timeout, this, &MainWindow::updateElapsed);

    refreshDevices();
}

MainWindow::~MainWindow() {
    if (translatorInstalled) {
        QApplication::removeTranslator(&translator);
    }
    delete ui;
}

void MainWindow::openSettings() {
    QDialog dialog(this);
    dialog.setWindowTitle(tr("Settings"));

    QSettings settings(QStringLiteral("NetworkPacket"), QStringLiteral("PacketCaptureAnalyzer"));
    QComboBox language;
    language.addItem(tr("English"), QStringLiteral("en"));
    language.addItem(tr("繁體中文"), QStringLiteral("zh_TW"));
    language.setCurrentIndex(
        std::max(0, language.findData(settings.value(QStringLiteral("ui/language"), QStringLiteral("en")))));

    QComboBox theme;
    theme.addItem(tr("Dark"), QStringLiteral("dark"));
    theme.addItem(tr("Light"), QStringLiteral("light"));
    theme.setCurrentIndex(
        std::max(0, theme.findData(settings.value(QStringLiteral("ui/theme"), QStringLiteral("dark")))));

    auto* formLayout = new QFormLayout(&dialog);
    formLayout->addRow(tr("Language:"), &language);
    formLayout->addRow(tr("Theme:"), &theme);

    auto* buttons = new QDialogButtonBox(
        QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
    buttons->button(QDialogButtonBox::Ok)->setText(tr("OK"));
    buttons->button(QDialogButtonBox::Cancel)->setText(tr("Cancel"));
    formLayout->addRow(buttons);
    connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);

    if (dialog.exec() != QDialog::Accepted) {
        return;
    }

    const QString selectedLanguage = language.currentData().toString();
    const QString selectedTheme = theme.currentData().toString();
    if (selectedLanguage == QStringLiteral("zh_TW")) {
        if (!translatorInstalled &&
            !translator.load(QStringLiteral(":/i18n/PacketCaptureAnalyzer_zh_TW.qm"))) {
            QMessageBox::warning(this, tr("Settings"), tr("Unable to load the selected language."));
            return;
        }
        if (!translatorInstalled) {
            QApplication::installTranslator(&translator);
            translatorInstalled = true;
        }
    } else if (translatorInstalled) {
        QApplication::removeTranslator(&translator);
        translatorInstalled = false;
    }

    settings.setValue(QStringLiteral("ui/language"), selectedLanguage);
    settings.setValue(QStringLiteral("ui/theme"), selectedTheme);
    settings.sync();
    if (settings.status() != QSettings::NoError) {
        QMessageBox::warning(this, tr("Settings"), tr("Settings could not be saved."));
    }

    applyTheme(selectedTheme);
    ui->statusLabel->setText(tr("Settings updated."));
    packetTableModel->refreshAppearance();
    updateStats();
}

void MainWindow::applyTheme(const QString& theme) {
    if (theme == QStringLiteral("light")) {
        QPalette palette = QApplication::style()->standardPalette();
        palette.setColor(QPalette::Window, QColor(245, 245, 245));
        palette.setColor(QPalette::WindowText, QColor(32, 32, 32));
        palette.setColor(QPalette::Base, QColor(255, 255, 255));
        palette.setColor(QPalette::AlternateBase, QColor(240, 240, 240));
        palette.setColor(QPalette::Text, QColor(32, 32, 32));
        palette.setColor(QPalette::Button, QColor(240, 240, 240));
        palette.setColor(QPalette::ButtonText, QColor(32, 32, 32));
        palette.setColor(QPalette::Highlight, QColor(45, 120, 200));
        palette.setColor(QPalette::HighlightedText, QColor(255, 255, 255));
        palette.setColor(QPalette::PlaceholderText, QColor(120, 120, 120));
        QApplication::setPalette(palette);
        return;
    }

    QPalette palette = QApplication::style()->standardPalette();
    palette.setColor(QPalette::Window, QColor(45, 45, 45));
    palette.setColor(QPalette::WindowText, QColor(235, 235, 235));
    palette.setColor(QPalette::Base, QColor(35, 35, 35));
    palette.setColor(QPalette::AlternateBase, QColor(48, 48, 48));
    palette.setColor(QPalette::Text, QColor(235, 235, 235));
    palette.setColor(QPalette::Button, QColor(53, 53, 53));
    palette.setColor(QPalette::ButtonText, QColor(235, 235, 235));
    palette.setColor(QPalette::Highlight, QColor(42, 130, 218));
    palette.setColor(QPalette::HighlightedText, QColor(255, 255, 255));
    palette.setColor(QPalette::PlaceholderText, QColor(160, 160, 160));
    palette.setColor(QPalette::ToolTipBase, QColor(55, 55, 55));
    palette.setColor(QPalette::ToolTipText, QColor(240, 240, 240));
    QApplication::setPalette(palette);
}

void MainWindow::changeEvent(QEvent* event) {
    if (event->type() == QEvent::LanguageChange && ui) {
        ui->retranslateUi(this);
        if (packetTableModel) {
            packetTableModel->retranslateHeaders();
            if (ui->packetTableView->currentIndex().isValid()) {
                showPacketDetails(ui->packetTableView->currentIndex(), QModelIndex());
            }
            updateStats();
        }
    }
    QMainWindow::changeEvent(event);
}

void MainWindow::refreshDevices() {
    ui->deviceComboBox->clear();

    const std::vector<PcapCapture::Device> devices = PcapCapture::listDevices();
    for (const PcapCapture::Device& device : devices) {
        const QString description = QString::fromStdString(device.description);
        const QString name = QString::fromStdString(device.name);
        ui->deviceComboBox->addItem(description + " - " + name, name);
    }

    ui->startCaptureButton->setEnabled(!devices.empty());
    if (devices.empty()) {
        ui->statusLabel->setText(tr("No network devices found."));
    } else {
        ui->statusLabel->setText(tr("Select a device and start capture."));
    }
}

void MainWindow::toggleCapture() {
    if (activeWorker) {
        activeWorker->requestStop();
        ui->startCaptureButton->setText(tr("Stopping..."));
        ui->startCaptureButton->setEnabled(false);
        ui->statusLabel->setText(tr("Stop requested."));
        return;
    }

    if (ui->deviceComboBox->currentIndex() < 0) {
        ui->statusLabel->setText(tr("Select a network device first."));
        return;
    }

    const QString deviceName = ui->deviceComboBox->currentData().toString();
    const int packetCount = ui->captureCountSpinBox->value();
    QString filter = ui->bpfFilterLineEdit->text().trimmed();
    if (filter.isEmpty()) {
        filter = filterExpression(ui->protocolFilterComboBox->currentData().toString());
    }
    auto* worker = new CaptureWorker(deviceName, packetCount, filter, this);
    activeWorker = worker;

    connect(worker, &CaptureWorker::output, this, &MainWindow::appendCaptureOutput);
    connect(worker, &CaptureWorker::packetCaptured, this, &MainWindow::addPacket);
    connect(worker, &CaptureWorker::captureStats,
            this, &MainWindow::captureStats);
    connect(worker, &QThread::finished, this, [this, worker]() {
        const bool stopRequested = worker->isStopRequested();
        activeWorker = nullptr;
        ui->startCaptureButton->setText(tr("Start Capture"));
        ui->startCaptureButton->setEnabled(ui->deviceComboBox->count() > 0);
        ui->refreshDevicesButton->setEnabled(true);
        ui->deviceComboBox->setEnabled(true);
        ui->captureCountSpinBox->setEnabled(true);
        ui->protocolFilterComboBox->setEnabled(true);
        ui->bpfFilterLineEdit->setEnabled(true);
        ui->settingsButton->setEnabled(true);
        ui->packetTableView->setSortingEnabled(true);
        ui->packetTableView->sortByColumn(0, Qt::AscendingOrder);
        ui->statusLabel->setText(stopRequested ? tr("Capture stopped.")
                                               : tr("Capture finished."));
        elapsedTimer->stop();
        updateElapsed();
        worker->deleteLater();
    });

    ui->startCaptureButton->setText(tr("Stop Capture"));
    ui->startCaptureButton->setEnabled(true);
    ui->refreshDevicesButton->setEnabled(false);
    ui->deviceComboBox->setEnabled(false);
    ui->captureCountSpinBox->setEnabled(false);
    ui->protocolFilterComboBox->setEnabled(false);
    ui->bpfFilterLineEdit->setEnabled(false);
    ui->settingsButton->setEnabled(false);
    ui->packetTableView->setSortingEnabled(false);
    ui->captureProgressBar->setMaximum(packetCount);
    ui->captureProgressBar->setValue(0);
    packetsCapturedThisRun = 0;
    ui->statusLabel->setText(tr("Capturing packets..."));
    captureElapsed.restart();
    elapsedTimer->start(250);
    worker->start();
}

void MainWindow::addPacket(const PcapCapture::CapturedPacket& packet) {
    packetTableModel->appendPacket(packet);
    ++packetsCapturedThisRun;

    ui->captureProgressBar->setValue(packetsCapturedThisRun);
    ui->statusLabel->setText(tr("Captured packet %1 of %2.")
                                 .arg(packetsCapturedThisRun)
                                 .arg(ui->captureProgressBar->maximum()));
    if (ui->autoScrollCheckBox->isChecked()) {
        ui->packetTableView->scrollToBottom();
    }
    updateStats();
}

void MainWindow::showPacketDetails(const QModelIndex& current, const QModelIndex&) {
    if (!current.isValid()) {
        return;
    }

    const QModelIndex sourceIndex = packetProxyModel->mapToSource(current);
    const int packetIndex = sourceIndex.data(Qt::UserRole).toInt();
    if (packetIndex < 0 || packetIndex >= static_cast<int>(packetRecords.size())) {
        return;
    }

    const PcapCapture::CapturedPacket& packet = packetRecords[packetIndex];
    populateDetailTree(ui->detailTreeWidget, packet);
    ui->hexTextEdit->setPlainText(formatHex(packet.packet.rawData));
    highlightHexRange();
}

void MainWindow::highlightHexRange() {
    ui->hexTextEdit->setExtraSelections({});
    QTreeWidgetItem* item = ui->detailTreeWidget->currentItem();
    if (!item) {
        return;
    }

    const size_t offset = item->data(0, Qt::UserRole).toULongLong();
    const size_t length = item->data(0, Qt::UserRole + 1).toULongLong();
    if (length == 0) {
        return;
    }

    QList<QTextEdit::ExtraSelection> selections;
    QTextCharFormat format;
    format.setBackground(QColor(255, 215, 0));
    format.setForeground(QColor(0, 0, 0));

    for (size_t byte = offset; byte < offset + length; ++byte) {
        const int line = static_cast<int>(byte / 16);
        const int column = static_cast<int>(byte % 16);
        const QTextBlock block = ui->hexTextEdit->document()->findBlockByNumber(line);
        if (!block.isValid()) {
            continue;
        }
        const int start = block.position() + 6 + column * 3 + (column >= 8 ? 1 : 0);
        QTextCursor cursor(ui->hexTextEdit->document());
        cursor.setPosition(start);
        cursor.setPosition(start + 2, QTextCursor::KeepAnchor);
        QTextEdit::ExtraSelection selection;
        selection.cursor = cursor;
        selection.format = format;
        selections.append(selection);
    }

    ui->hexTextEdit->setExtraSelections(selections);
}

void MainWindow::saveLog() {
    if (packetRecords.empty()) {
        ui->statusLabel->setText(tr("No packets to save."));
        return;
    }

    const QString fileName = QFileDialog::getSaveFileName(
        this,
        tr("Save Capture Log"),
        QStringLiteral("capture_log.txt"),
        tr("Text files (*.txt);;All files (*)"));
    if (fileName.isEmpty()) {
        return;
    }

    QFile file(fileName);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Text)) {
        ui->statusLabel->setText(tr("Unable to save capture log."));
        return;
    }

    QTextStream stream(&file);
    stream << tr("No.\tTime\tSource\tDestination\tProtocol\tLength\tInfo\n");
    for (size_t i = 0; i < packetRecords.size(); ++i) {
        const PcapCapture::CapturedPacket& packet = packetRecords[i];
        stream << static_cast<qulonglong>(i + 1) << '\t'
               << formatTime(packet) << '\t'
               << sourceAddress(packet.packet) << '\t'
               << destinationAddress(packet.packet) << '\t'
               << protocolName(packet.packet) << '\t'
               << packet.capturedLength << '\t'
               << QString::fromStdString(packet.packet.summary()) << '\n';
    }
    file.close();
    ui->statusLabel->setText(tr("Capture log saved."));
}

void MainWindow::savePcap() {
    if (packetRecords.empty()) {
        ui->statusLabel->setText(tr("No packets to save."));
        return;
    }

    const QString fileName = QFileDialog::getSaveFileName(
        this, tr("Save PCAP"), "capture.pcap", tr("PCAP files (*.pcap);;All files (*)"));
    if (fileName.isEmpty()) return;

    QFile file(fileName);
    if (!file.open(QIODevice::WriteOnly)) {
        ui->statusLabel->setText(tr("Unable to save PCAP."));
        return;
    }

    QDataStream stream(&file);
    stream.setByteOrder(QDataStream::LittleEndian);
    stream << quint32(0xa1b2c3d4)
           << quint16(2) << quint16(4)
           << qint32(0) << quint32(0)
           << quint32(65535) << quint32(1);

    for (const PcapCapture::CapturedPacket& packet : packetRecords) {
        stream << quint32(packet.timestampSeconds)
               << quint32(packet.timestampMicroseconds)
               << quint32(packet.capturedLength)
               << quint32(packet.originalLength);
        stream.writeRawData(reinterpret_cast<const char*>(packet.packet.rawData.data()),
                            static_cast<int>(packet.packet.rawData.size()));
    }
    file.close();
    ui->statusLabel->setText(tr("PCAP saved."));
}

void MainWindow::saveCsv() {
    if (packetRecords.empty()) {
        ui->statusLabel->setText(tr("No packets to save."));
        return;
    }

    const QString fileName = QFileDialog::getSaveFileName(
        this, tr("Save CSV"), "capture.csv", tr("CSV files (*.csv);;All files (*)"));
    if (fileName.isEmpty()) return;

    QFile file(fileName);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Text)) {
        ui->statusLabel->setText(tr("Unable to save CSV."));
        return;
    }

    QTextStream stream(&file);
    stream << tr("No.,Time,Source,Destination,Protocol,Length,Info\n");
    for (size_t i = 0; i < packetRecords.size(); ++i) {
        const PcapCapture::CapturedPacket& packet = packetRecords[i];
        stream << i + 1 << ','
               << csvEscape(formatTime(packet)) << ','
               << csvEscape(sourceAddress(packet.packet)) << ','
               << csvEscape(destinationAddress(packet.packet)) << ','
               << csvEscape(protocolName(packet.packet)) << ','
               << packet.capturedLength << ','
               << csvEscape(QString::fromStdString(packet.packet.summary())) << '\n';
    }
    file.close();
    ui->statusLabel->setText(tr("CSV saved."));
}

void MainWindow::applyDisplayFilter() {
    packetProxyModel->setFilterText(ui->displayFilterLineEdit->text());
    ui->statusLabel->setText(tr("Display filter applied."));
}

void MainWindow::findNext() {
    const QString searchText = ui->searchLineEdit->text();
    if (searchText.isEmpty()) {
        ui->statusLabel->setText(tr("Enter text to search."));
        return;
    }

    const int rowCount = packetProxyModel->rowCount();
    const int columnCount = packetProxyModel->columnCount();
    if (rowCount == 0) {
        ui->statusLabel->setText(tr("No packets to search."));
        return;
    }

    QModelIndex current = ui->packetTableView->currentIndex();
    int startRow = current.isValid() ? current.row() : 0;
    int startColumn = current.isValid() ? current.column() + 1 : 0;
    if (startRow < 0) {
        startRow = 0;
        startColumn = 0;
    }

    for (int offset = 0; offset < rowCount * columnCount; ++offset) {
        const int absoluteIndex = startRow * columnCount + startColumn + offset;
        const int wrappedIndex = absoluteIndex % (rowCount * columnCount);
        const int row = wrappedIndex / columnCount;
        const int column = wrappedIndex % columnCount;
        const QModelIndex index = packetProxyModel->index(row, column);
        if (index.data(Qt::DisplayRole).toString().contains(searchText, Qt::CaseInsensitive)) {
            ui->packetTableView->setCurrentIndex(index);
            ui->packetTableView->selectRow(row);
            ui->statusLabel->setText(tr("Search result selected."));
            return;
        }
    }

    ui->statusLabel->setText(tr("Search text not found."));
}

void MainWindow::updateElapsed() {
    const qint64 elapsedSeconds = captureElapsed.elapsed() / 1000;
    ui->elapsedLabel->setText(tr("Elapsed: %1s").arg(elapsedSeconds));
}

void MainWindow::captureStats(int received, int dropped, int interfaceDropped) {
    capturedPacketsReceived = received;
    capturedPacketsDropped = dropped + interfaceDropped;
    updateStats();
}

void MainWindow::updateStats() {
    std::map<QString, int> protocolCounts;
    qint64 bytes = 0;
    for (const PcapCapture::CapturedPacket& packet : packetRecords) {
        ++protocolCounts[protocolName(packet.packet)];
        bytes += packet.capturedLength;
    }

    const qint64 elapsedMilliseconds = std::max<qint64>(1, captureElapsed.elapsed());
    const qint64 packetsPerSecond = packetRecords.size() * 1000 / elapsedMilliseconds;
    const qint64 bytesPerSecond = bytes * 1000 / elapsedMilliseconds;

    QStringList protocolLines;
    for (const auto& entry : protocolCounts) {
        protocolLines << QStringLiteral("%1:%2").arg(entry.first).arg(entry.second);
    }

    ui->captureStatsLabel->setText(
        tr("Packets: %1 | Dropped: %2 | pps: %3 | B/s: %4 | %5")
            .arg(packetRecords.size())
            .arg(capturedPacketsDropped)
            .arg(packetsPerSecond)
            .arg(bytesPerSecond)
            .arg(protocolLines.join(" ")));
}

void MainWindow::followStream() {
    const QModelIndex current = ui->packetTableView->currentIndex();
    if (!current.isValid()) {
        ui->statusLabel->setText(tr("Select a TCP packet first."));
        return;
    }

    const QModelIndex sourceIndex = packetProxyModel->mapToSource(current);
    const int packetIndex = sourceIndex.data(Qt::UserRole).toInt();
    if (packetIndex < 0 || packetIndex >= static_cast<int>(packetRecords.size())) {
        return;
    }

    ui->streamTextEdit->setPlainText(followStreamText(packetRecords, packetRecords[packetIndex]));
    ui->packetDetailTabWidget->setCurrentIndex(1);
}

void MainWindow::toggleBookmark() {
    const QModelIndex current = ui->packetTableView->currentIndex();
    if (!current.isValid()) return;
    const QModelIndex sourceIndex = packetProxyModel->mapToSource(current);
    const int packetIndex = sourceIndex.data(Qt::UserRole).toInt();
    if (bookmarkedPackets.contains(packetIndex)) {
        bookmarkedPackets.remove(packetIndex);
    } else {
        bookmarkedPackets.insert(packetIndex);
    }
    packetTableModel->bookmarkChanged(packetIndex);
}

void MainWindow::showContextMenu(const QPoint& position) {
    const QModelIndex current = ui->packetTableView->indexAt(position);
    if (!current.isValid()) return;
    ui->packetTableView->setCurrentIndex(current);

    QMenu menu(this);
    QAction* copyAction = menu.addAction(tr("Copy Row"));
    QAction* sourceAction = menu.addAction(tr("Filter by Source"));
    QAction* destinationAction = menu.addAction(tr("Filter by Destination"));
    QAction* protocolAction = menu.addAction(tr("Filter by Protocol"));
    QAction* streamAction = menu.addAction(tr("Follow TCP Stream"));
    QAction* bookmarkAction = menu.addAction(tr("Toggle Bookmark"));

    connect(copyAction, &QAction::triggered, this, &MainWindow::copySelected);
    connect(sourceAction, &QAction::triggered, this, &MainWindow::filterBySelectedSource);
    connect(destinationAction, &QAction::triggered, this, &MainWindow::filterBySelectedDestination);
    connect(protocolAction, &QAction::triggered, this, &MainWindow::filterBySelectedProtocol);
    connect(streamAction, &QAction::triggered, this, &MainWindow::followStream);
    connect(bookmarkAction, &QAction::triggered, this, &MainWindow::toggleBookmark);

    menu.exec(ui->packetTableView->viewport()->mapToGlobal(position));
}

void MainWindow::copySelected() {
    const QModelIndex current = ui->packetTableView->currentIndex();
    if (!current.isValid()) return;
    QStringList fields;
    for (int column = 0; column < packetProxyModel->columnCount(); ++column) {
        fields << packetProxyModel->index(current.row(), column).data(Qt::DisplayRole).toString();
    }
    QApplication::clipboard()->setText(fields.join('\t'));
}

void MainWindow::filterBySelectedSource() {
    const QModelIndex current = ui->packetTableView->currentIndex();
    if (!current.isValid()) return;
    const QModelIndex source = packetProxyModel->mapToSource(current);
    const int packetIndex = source.data(Qt::UserRole).toInt();
    ui->displayFilterLineEdit->setText(
        QStringLiteral("src=%1").arg(sourceAddress(packetRecords[packetIndex].packet)));
    applyDisplayFilter();
}

void MainWindow::filterBySelectedDestination() {
    const QModelIndex current = ui->packetTableView->currentIndex();
    if (!current.isValid()) return;
    const QModelIndex source = packetProxyModel->mapToSource(current);
    const int packetIndex = source.data(Qt::UserRole).toInt();
    ui->displayFilterLineEdit->setText(
        QStringLiteral("dst=%1").arg(destinationAddress(packetRecords[packetIndex].packet)));
    applyDisplayFilter();
}

void MainWindow::filterBySelectedProtocol() {
    const QModelIndex current = ui->packetTableView->currentIndex();
    if (!current.isValid()) return;
    const QModelIndex source = packetProxyModel->mapToSource(current);
    const int packetIndex = source.data(Qt::UserRole).toInt();
    ui->displayFilterLineEdit->setText(protocolName(packetRecords[packetIndex].packet).toLower());
    applyDisplayFilter();
}

void MainWindow::appendCaptureOutput(const QString& text) {
    ui->statusLabel->setText(text);
}

#include "mainwindow.moc"
