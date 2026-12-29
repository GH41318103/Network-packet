#include "CaptureImport.h"

#include "PacketParser.h"

#include <QByteArray>
#include <QCoreApplication>
#include <QIODevice>
#include <QtEndian>

#include <algorithm>
#include <utility>

namespace {

constexpr uint32_t MAX_PACKET_SIZE = 262144; // The largest snapshot length libpcap accepts

enum class Status {
    Complete,
    NotACapture,
    Damaged,
    LimitReached,
};

uint16_t read16(const QByteArray& data, qsizetype offset, bool bigEndian) {
    const char* field = data.constData() + offset;
    return bigEndian ? qFromBigEndian<quint16>(field) : qFromLittleEndian<quint16>(field);
}

uint32_t read32(const QByteArray& data, qsizetype offset, bool bigEndian) {
    const char* field = data.constData() + offset;
    return bigEndian ? qFromBigEndian<quint32>(field) : qFromLittleEndian<quint32>(field);
}

uint64_t read64(const QByteArray& data, qsizetype offset, bool bigEndian) {
    const char* field = data.constData() + offset;
    return bigEndian ? qFromBigEndian<quint64>(field) : qFromLittleEndian<quint64>(field);
}

// Collects packets until a limit is reached.
class PacketCollector {
public:
    PacketCollector(std::vector<CapturedPacket>& packets, const ImportLimits& limits)
        : packets(packets), limits(limits) {}

    bool hasRoomFor(uint32_t size) const {
        return packets.size() < limits.packets && totalBytes + size <= limits.bytes;
    }

    void add(const std::vector<uint8_t>& bytes, int linkType, uint32_t originalLength,
             long long seconds, long microseconds) {
        CapturedPacket packet;
        packet.packet = parser.parse(bytes, linkType);
        packet.timestampSeconds = seconds;
        packet.timestampMicroseconds = microseconds;
        packet.capturedLength = static_cast<uint32_t>(bytes.size());
        packet.originalLength = originalLength;
        totalBytes += packet.capturedLength;
        packets.push_back(std::move(packet));
    }

private:
    std::vector<CapturedPacket>& packets;
    const ImportLimits limits;
    PacketParser parser;
    qint64 totalBytes = 0;
};

// Classic PCAP: a file header followed by packets that all share its link type.
class PcapReader {
public:
    PcapReader(QIODevice& device, PacketCollector& collector)
        : device(device), collector(collector) {}

    Status read() {
        const QByteArray fileHeader = device.read(24);
        if (fileHeader.size() != 24) {
            return Status::NotACapture;
        }
        const uint32_t magic = read32(fileHeader, 0, false);
        const bool bigEndian = magic == 0xD4C3B2A1 || magic == 0x4D3CB2A1;
        const bool nanoseconds = magic == 0xA1B23C4D || magic == 0x4D3CB2A1;
        if (!bigEndian && !nanoseconds && magic != 0xA1B2C3D4) {
            return Status::NotACapture;
        }
        // The upper bits hold optional frame check sequence information.
        const int linkType = static_cast<int>(read32(fileHeader, 20, bigEndian) & 0xFFFF);

        for (;;) {
            const QByteArray header = device.read(16);
            if (header.isEmpty() && device.atEnd()) {
                return Status::Complete;
            }
            if (header.size() != 16) {
                return Status::Damaged;
            }
            const uint32_t fraction = read32(header, 4, bigEndian);
            const uint32_t capturedLength = read32(header, 8, bigEndian);
            if (capturedLength > MAX_PACKET_SIZE) {
                return Status::Damaged;
            }
            if (!collector.hasRoomFor(capturedLength)) {
                return Status::LimitReached;
            }
            std::vector<uint8_t> bytes(capturedLength);
            if (device.read(reinterpret_cast<char*>(bytes.data()), capturedLength) !=
                static_cast<qint64>(capturedLength)) {
                return Status::Damaged;
            }
            collector.add(bytes, linkType, read32(header, 12, bigEndian),
                          read32(header, 0, bigEndian),
                          static_cast<long>(nanoseconds ? fraction / 1000 : fraction));
        }
    }

private:
    QIODevice& device;
    PacketCollector& collector;
};

// PCAPNG: a sequence of blocks. A section header sets the byte order, and packets
// refer to the interface descriptions that precede them in the same section.
class PcapngReader {
public:
    PcapngReader(QIODevice& device, PacketCollector& collector)
        : device(device), collector(collector) {}

    Status read() {
        bool first = true;
        for (;;) {
            const QByteArray header = device.read(8);
            if (header.isEmpty() && device.atEnd()) {
                return first ? Status::NotACapture : Status::Complete;
            }
            if (header.size() != 8) {
                return first ? Status::NotACapture : Status::Damaged;
            }
            const Status status = readBlock(header);
            if (status != Status::Complete) {
                return first ? Status::NotACapture : status;
            }
            first = false;
        }
    }

private:
    struct Interface {
        int linkType = LinkType::Ethernet;
        uint32_t snapshotLength = 0; // 0 means unlimited
        uint64_t unitsPerSecond = 1000000;
        bool decimalUnits = true;
        int64_t offsetSeconds = 0;
    };

    static constexpr uint32_t SECTION_HEADER = 0x0A0D0D0A; // Same in either byte order
    static constexpr uint32_t INTERFACE_DESCRIPTION = 1;
    static constexpr uint32_t OBSOLETE_PACKET = 2;
    static constexpr uint32_t SIMPLE_PACKET = 3;
    static constexpr uint32_t ENHANCED_PACKET = 6;

    // Comments and other options may accompany the packet data.
    static constexpr uint32_t MAX_BLOCK_SIZE = 16 * 1024 * 1024;

    // Reads one block, given its type and length fields.
    Status readBlock(const QByteArray& header) {
        QByteArray body;
        const bool isSection = read32(header, 0, bigEndian) == SECTION_HEADER;
        if (isSection) {
            // The byte order is needed before the block length can be interpreted.
            body = device.read(4);
            if (body == QByteArray::fromHex("1a2b3c4d")) {
                bigEndian = true;
            } else if (body == QByteArray::fromHex("4d3c2b1a")) {
                bigEndian = false;
            } else {
                return Status::Damaged;
            }
        }

        const uint32_t type = read32(header, 0, bigEndian);
        const uint32_t blockLength = read32(header, 4, bigEndian);
        if (blockLength % 4 != 0 || blockLength < 12 + body.size()) {
            return Status::Damaged;
        }
        const qint64 remaining = static_cast<qint64>(blockLength) - 12 - body.size();
        const bool isKnown = isSection || type == INTERFACE_DESCRIPTION || type == OBSOLETE_PACKET ||
                             type == SIMPLE_PACKET || type == ENHANCED_PACKET;
        if (isKnown) {
            if (blockLength > MAX_BLOCK_SIZE) {
                return Status::Damaged;
            }
            const QByteArray rest = device.read(remaining);
            if (rest.size() != remaining) {
                return Status::Damaged;
            }
            body += rest;
        } else if (device.skip(remaining) != remaining) {
            return Status::Damaged;
        }

        const QByteArray trailer = device.read(4);
        if (trailer.size() != 4 || read32(trailer, 0, bigEndian) != blockLength) {
            return Status::Damaged;
        }

        if (isSection) {
            interfaces.clear();
            // Byte-order magic, major and minor version, section length.
            return body.size() >= 16 && read16(body, 4, bigEndian) == 1 ? Status::Complete
                                                                         : Status::Damaged;
        }
        switch (type) {
        case INTERFACE_DESCRIPTION: return readInterface(body);
        case ENHANCED_PACKET: return readTimedPacket(body, false);
        case OBSOLETE_PACKET: return readTimedPacket(body, true);
        case SIMPLE_PACKET: return readSimplePacket(body);
        default: return Status::Complete;
        }
    }

    Status readInterface(const QByteArray& body) {
        if (body.size() < 8) {
            return Status::Damaged;
        }
        Interface interface;
        interface.linkType = read16(body, 0, bigEndian);
        interface.snapshotLength = read32(body, 4, bigEndian);

        qsizetype position = 8;
        while (position + 4 <= body.size()) {
            const uint16_t code = read16(body, position, bigEndian);
            const uint16_t length = read16(body, position + 2, bigEndian);
            position += 4;
            if (code == 0) {
                break;
            }
            if (position + length > body.size()) {
                return Status::Damaged;
            }
            if (code == 9 && length == 1) { // if_tsresol
                const uint8_t resolution = static_cast<uint8_t>(body[position]);
                const int exponent = resolution & 0x7F;
                interface.decimalUnits = (resolution & 0x80) == 0;
                if (exponent > (interface.decimalUnits ? 19 : 63)) {
                    return Status::Damaged; // Does not fit in the 64-bit timestamp.
                }
                interface.unitsPerSecond = 1;
                for (int i = 0; i < exponent; ++i) {
                    interface.unitsPerSecond *= interface.decimalUnits ? 10 : 2;
                }
            } else if (code == 14 && length == 8) { // if_tsoffset
                interface.offsetSeconds = static_cast<int64_t>(read64(body, position, bigEndian));
            }
            position += (length + 3) / 4 * 4; // Options are padded to 32 bits.
        }
        interfaces.push_back(interface);
        return Status::Complete;
    }

    // Enhanced Packet Block, or its obsolete predecessor, which only differs in how
    // the first four bytes are used.
    Status readTimedPacket(const QByteArray& body, bool obsolete) {
        if (body.size() < 20) {
            return Status::Damaged;
        }
        const uint32_t id = obsolete ? read16(body, 0, bigEndian) : read32(body, 0, bigEndian);
        if (id >= interfaces.size()) {
            return Status::Damaged;
        }
        const Interface& interface = interfaces[id];
        const uint64_t timestamp = (static_cast<uint64_t>(read32(body, 4, bigEndian)) << 32) |
                                   read32(body, 8, bigEndian);
        const auto seconds = static_cast<int64_t>(timestamp / interface.unitsPerSecond);
        return addPacket(body, 20, read32(body, 12, bigEndian), read32(body, 16, bigEndian),
                         interface, seconds + interface.offsetSeconds,
                         microseconds(timestamp % interface.unitsPerSecond, interface));
    }

    // Simple Packet Blocks belong to the first interface and have no timestamp.
    Status readSimplePacket(const QByteArray& body) {
        if (body.size() < 4 || interfaces.empty()) {
            return Status::Damaged;
        }
        const Interface& interface = interfaces.front();
        const uint32_t originalLength = read32(body, 0, bigEndian);
        const uint32_t capturedLength =
            interface.snapshotLength == 0 ? originalLength
                                          : std::min(originalLength, interface.snapshotLength);
        return addPacket(body, 4, capturedLength, originalLength, interface, 0, 0);
    }

    Status addPacket(const QByteArray& body, qsizetype offset, uint32_t capturedLength,
                     uint32_t originalLength, const Interface& interface, int64_t seconds,
                     long microseconds) {
        if (capturedLength > MAX_PACKET_SIZE ||
            static_cast<qsizetype>(capturedLength) > body.size() - offset) {
            return Status::Damaged;
        }
        if (!collector.hasRoomFor(capturedLength)) {
            return Status::LimitReached;
        }
        const auto* data = reinterpret_cast<const uint8_t*>(body.constData()) + offset;
        collector.add(std::vector<uint8_t>(data, data + capturedLength), interface.linkType,
                      originalLength, seconds, microseconds);
        return Status::Complete;
    }

    static long microseconds(uint64_t fraction, const Interface& interface) {
        uint64_t units = interface.unitsPerSecond;
        while (units > 1000000000000) { // Keeps the multiplication below within 64 bits.
            const uint64_t base = interface.decimalUnits ? 10 : 2;
            units /= base;
            fraction /= base;
        }
        return static_cast<long>(fraction * 1000000 / units);
    }

    QIODevice& device;
    PacketCollector& collector;
    bool bigEndian = false;
    std::vector<Interface> interfaces;
};

} // namespace

ImportResult readCapture(QIODevice& device, const ImportLimits& limits) {
    ImportResult result;
    PacketCollector collector(result.packets, limits);
    const Status status = device.peek(4) == QByteArray::fromHex("0a0d0d0a")
                              ? PcapngReader(device, collector).read()
                              : PcapReader(device, collector).read();
    switch (status) {
    case Status::Complete:
        break;
    case Status::NotACapture:
        result.error = QCoreApplication::translate(
            "MainWindow", "The file is not a PCAP or PCAPNG capture.");
        break;
    case Status::Damaged:
        result.warning =
            QCoreApplication::translate(
                "MainWindow", "The file is incomplete or damaged. Only the first %1 packets were loaded.")
                .arg(result.packets.size());
        break;
    case Status::LimitReached:
        result.warning =
            QCoreApplication::translate(
                "MainWindow", "The file is too large. Only the first %1 packets were loaded.")
                .arg(result.packets.size());
        break;
    }
    return result;
}
