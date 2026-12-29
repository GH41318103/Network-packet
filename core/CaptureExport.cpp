#include "CaptureExport.h"

#include "PacketAnalysis.h"
#include "PacketInfo.h"

#include <QCoreApplication>
#include <QDataStream>
#include <QDateTime>
#include <QIODevice>
#include <QTextStream>

#include <algorithm>

namespace {

QString csvEscape(const QString& value) {
    QString escaped = value;
    escaped.replace("\"", "\"\"");
    if (escaped.contains(',') || escaped.contains('"') || escaped.contains('\n')) {
        return "\"" + escaped + "\"";
    }
    return escaped;
}

bool finish(QTextStream& stream) {
    stream.flush();
    return stream.status() == QTextStream::Ok;
}

} // namespace

QString formatTime(const CapturedPacket& packet) {
    const qint64 milliseconds = packet.timestampSeconds * 1000 +
                                packet.timestampMicroseconds / 1000;
    return QDateTime::fromMSecsSinceEpoch(milliseconds).toString(QStringLiteral("yyyy-MM-dd HH:mm:ss.zzz"));
}

bool writeLog(QIODevice& device, const std::vector<CapturedPacket>& packets, qint64 firstNumber) {
    QTextStream stream(&device);
    stream << QCoreApplication::translate(
        "MainWindow", "No.\tTime\tSource\tDestination\tProtocol\tLength\tInfo\n");
    for (size_t i = 0; i < packets.size(); ++i) {
        const CapturedPacket& packet = packets[i];
        stream << firstNumber + static_cast<qint64>(i) << '\t'
               << formatTime(packet) << '\t'
               << sourceAddress(packet.packet) << '\t'
               << destinationAddress(packet.packet) << '\t'
               << protocolName(packet.packet) << '\t'
               << packet.capturedLength << '\t'
               << packetInfo(packet.packet) << '\n';
    }
    return finish(stream);
}

bool writeCsv(QIODevice& device, const std::vector<CapturedPacket>& packets, qint64 firstNumber) {
    QTextStream stream(&device);
    stream << QCoreApplication::translate(
        "MainWindow", "No.,Time,Source,Destination,Protocol,Length,Info\n");
    for (size_t i = 0; i < packets.size(); ++i) {
        const CapturedPacket& packet = packets[i];
        stream << firstNumber + static_cast<qint64>(i) << ','
               << csvEscape(formatTime(packet)) << ','
               << csvEscape(sourceAddress(packet.packet)) << ','
               << csvEscape(destinationAddress(packet.packet)) << ','
               << csvEscape(protocolName(packet.packet)) << ','
               << packet.capturedLength << ','
               << csvEscape(packetInfo(packet.packet)) << '\n';
    }
    return finish(stream);
}

bool haveSameLinkType(const std::vector<CapturedPacket>& packets) {
    return std::all_of(packets.begin(), packets.end(), [&](const CapturedPacket& packet) {
        return pcapFileLinkType(packet.packet.linkType) ==
               pcapFileLinkType(packets.front().packet.linkType);
    });
}

bool writePcap(QIODevice& device, const std::vector<CapturedPacket>& packets) {
    const uint32_t linkType =
        pcapFileLinkType(packets.empty() ? LinkType::Ethernet : packets.front().packet.linkType);

    QDataStream stream(&device);
    stream.setByteOrder(QDataStream::LittleEndian);
    stream << quint32(0xa1b2c3d4)
           << quint16(2) << quint16(4)
           << qint32(0) << quint32(0)
           << quint32(65535) << quint32(linkType);

    for (const CapturedPacket& packet : packets) {
        stream << quint32(packet.timestampSeconds)
               << quint32(packet.timestampMicroseconds)
               << quint32(packet.capturedLength)
               << quint32(packet.originalLength);
        stream.writeRawData(reinterpret_cast<const char*>(packet.packet.rawData.data()),
                            static_cast<int>(packet.packet.rawData.size()));
    }
    return stream.status() == QDataStream::Ok;
}
