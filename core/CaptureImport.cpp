#include "CaptureImport.h"

#include "PacketParser.h"

#include <QByteArray>
#include <QCoreApplication>
#include <QIODevice>
#include <QtEndian>

#include <utility>

namespace {

constexpr qint64 FILE_HEADER_SIZE = 24;
constexpr qint64 PACKET_HEADER_SIZE = 16;
constexpr uint32_t MAX_PACKET_SIZE = 262144; // The largest snapshot length libpcap accepts

uint32_t readField(const QByteArray& header, qsizetype offset, bool bigEndian) {
    const char* field = header.constData() + offset;
    return bigEndian ? qFromBigEndian<quint32>(field) : qFromLittleEndian<quint32>(field);
}

} // namespace

ImportResult readPcap(QIODevice& device, const ImportLimits& limits) {
    ImportResult result;

    const QByteArray fileHeader = device.read(FILE_HEADER_SIZE);
    if (fileHeader.startsWith("\x0A\x0D\x0D\x0A")) {
        result.error = QCoreApplication::translate(
            "MainWindow", "PCAPNG files are not supported. Save the capture in PCAP format first, "
                          "for example with Save As in Wireshark.");
        return result;
    }

    bool bigEndian = false;
    bool nanoseconds = false;
    bool valid = fileHeader.size() == FILE_HEADER_SIZE;
    if (valid) {
        const uint32_t magic = readField(fileHeader, 0, false);
        bigEndian = magic == 0xD4C3B2A1 || magic == 0x4D3CB2A1;
        nanoseconds = magic == 0xA1B23C4D || magic == 0x4D3CB2A1;
        valid = bigEndian || nanoseconds || magic == 0xA1B2C3D4;
    }
    if (!valid) {
        result.error = QCoreApplication::translate("MainWindow", "The file is not a PCAP capture.");
        return result;
    }

    // The upper bits hold optional frame check sequence information.
    const int linkType = static_cast<int>(readField(fileHeader, 20, bigEndian) & 0xFFFF);
    const PacketParser parser;
    qint64 totalBytes = 0;
    bool damaged = false;
    bool limited = false;
    for (;;) {
        const QByteArray header = device.read(PACKET_HEADER_SIZE);
        if (header.isEmpty() && device.atEnd()) {
            break;
        }
        if (header.size() != PACKET_HEADER_SIZE) {
            damaged = true;
            break;
        }

        CapturedPacket packet;
        packet.timestampSeconds = readField(header, 0, bigEndian);
        const uint32_t fraction = readField(header, 4, bigEndian);
        packet.timestampMicroseconds = static_cast<long>(nanoseconds ? fraction / 1000 : fraction);
        packet.capturedLength = readField(header, 8, bigEndian);
        packet.originalLength = readField(header, 12, bigEndian);
        if (packet.capturedLength > MAX_PACKET_SIZE) {
            damaged = true;
            break;
        }

        totalBytes += packet.capturedLength;
        if (result.packets.size() >= limits.packets || totalBytes > limits.bytes) {
            limited = true;
            break;
        }

        std::vector<uint8_t> bytes(packet.capturedLength);
        if (device.read(reinterpret_cast<char*>(bytes.data()), packet.capturedLength) !=
            static_cast<qint64>(packet.capturedLength)) {
            damaged = true;
            break;
        }
        packet.packet = parser.parse(bytes, linkType);
        result.packets.push_back(std::move(packet));
    }

    if (damaged) {
        result.warning =
            QCoreApplication::translate(
                "MainWindow", "The file is incomplete or damaged. Only the first %1 packets were loaded.")
                .arg(result.packets.size());
    } else if (limited) {
        result.warning =
            QCoreApplication::translate(
                "MainWindow", "The file is too large. Only the first %1 packets were loaded.")
                .arg(result.packets.size());
    }
    return result;
}
