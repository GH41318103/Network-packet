#include "TcpStream.h"

#include "PacketAnalysis.h"

#include <QCoreApplication>
#include <QStringList>

#include <algorithm>
#include <utility>

namespace {

// Signed distance between sequence numbers, which wrap around at 2^32.
int32_t distance(uint32_t from, uint32_t to) {
    return static_cast<int32_t>(to - from);
}

// Whether packet was sent by the source (or, if reversed, the destination) of selected.
bool sameDirection(const Packet& packet, const Packet& selected, bool reversed) {
    const uint16_t sourcePort = reversed ? selected.tcp.destinationPort : selected.tcp.sourcePort;
    const uint16_t destinationPort =
        reversed ? selected.tcp.sourcePort : selected.tcp.destinationPort;
    if (packet.tcp.sourcePort != sourcePort || packet.tcp.destinationPort != destinationPort) {
        return false;
    }
    if (packet.hasIPv4 && selected.hasIPv4) {
        const IPv4Header& ip = selected.ipv4;
        return packet.ipv4.sourceAddress == (reversed ? ip.destinationAddress : ip.sourceAddress) &&
               packet.ipv4.destinationAddress == (reversed ? ip.sourceAddress : ip.destinationAddress);
    }
    if (packet.hasIPv6 && selected.hasIPv6) {
        const IPv6Header& ip = selected.ipv6;
        return packet.ipv6.sourceAddress == (reversed ? ip.destinationAddress : ip.sourceAddress) &&
               packet.ipv6.destinationAddress == (reversed ? ip.sourceAddress : ip.destinationAddress);
    }
    return false;
}

// One direction of the conversation.
class Direction {
public:
    Direction(bool forward, std::vector<StreamChunk>& chunks) : forward(forward), chunks(chunks) {}

    void synchronize(uint32_t sequence) {
        if (hasSyn && synSequence == sequence) {
            return; // Retransmitted SYN.
        }
        flush(); // The same ports are being reused for a new connection.
        hasSyn = started = true;
        synSequence = sequence;
        next = sequence + 1;
    }

    void receive(uint32_t sequence, std::vector<uint8_t> data) {
        if (data.empty()) {
            return;
        }
        if (!started) { // The capture began in the middle of the connection.
            started = true;
            next = sequence;
        }
        if (distance(next, sequence) > 0) {
            pending.push_back({sequence, std::move(data)});
            return;
        }
        append(sequence, data, 0);
        drain();
    }

    // The peer has received everything before sequence. Data that is still missing
    // was therefore delivered but not captured, so waiting for it is pointless.
    void acknowledge(uint32_t sequence) {
        while (!pending.empty() && distance(firstPending()->sequence, sequence) > 0) {
            skipGap();
        }
    }

    void flush() {
        while (!pending.empty()) {
            skipGap();
        }
    }

private:
    struct Segment {
        uint32_t sequence;
        std::vector<uint8_t> data;
    };

    std::vector<Segment>::iterator firstPending() {
        return std::min_element(pending.begin(), pending.end(),
                                [this](const Segment& left, const Segment& right) {
                                    return distance(next, left.sequence) <
                                           distance(next, right.sequence);
                                });
    }

    void drain() {
        while (!pending.empty()) {
            const auto first = firstPending();
            if (distance(next, first->sequence) > 0) {
                return;
            }
            const Segment segment = std::move(*first);
            pending.erase(first);
            append(segment.sequence, segment.data, 0);
        }
    }

    void skipGap() {
        const auto first = firstPending();
        const Segment segment = std::move(*first);
        pending.erase(first);
        const size_t missing = static_cast<size_t>(distance(next, segment.sequence));
        next = segment.sequence;
        append(segment.sequence, segment.data, missing);
        drain();
    }

    // Adds the part of data that was not seen before. sequence is not after next.
    void append(uint32_t sequence, const std::vector<uint8_t>& data, size_t missing) {
        const size_t seen = static_cast<size_t>(distance(sequence, next));
        if (seen >= data.size()) {
            return;
        }
        if (chunks.empty() || chunks.back().forward != forward || missing > 0) {
            chunks.push_back({forward, missing, {}});
        }
        std::vector<uint8_t>& target = chunks.back().data;
        target.insert(target.end(), data.begin() + seen, data.end());
        next = sequence + static_cast<uint32_t>(data.size());
    }

    const bool forward;
    std::vector<StreamChunk>& chunks;
    std::vector<Segment> pending;
    bool started = false;
    bool hasSyn = false;
    uint32_t synSequence = 0;
    uint32_t next = 0; // Next expected sequence number
};

} // namespace

std::vector<StreamChunk> reassembleTcpStream(const std::vector<CapturedPacket>& packets,
                                             const Packet& selected) {
    std::vector<StreamChunk> chunks;
    if (!selected.hasTCP) {
        return chunks;
    }

    Direction forward(true, chunks);
    Direction backward(false, chunks);
    for (const CapturedPacket& captured : packets) {
        const Packet& packet = captured.packet;
        if (!packet.hasTCP) continue;
        const bool isForward = sameDirection(packet, selected, false);
        if (!isForward && !sameDirection(packet, selected, true)) continue;

        Direction& sender = isForward ? forward : backward;
        Direction& receiver = isForward ? backward : forward;
        uint32_t sequence = packet.tcp.sequenceNumber;
        if (packet.tcp.isAck()) {
            receiver.acknowledge(packet.tcp.acknowledgementNumber);
        }
        if (packet.tcp.isSyn()) {
            sender.synchronize(sequence);
            ++sequence; // The SYN itself occupies one sequence number.
        }
        sender.receive(sequence, tcpPayload(packet));
    }
    forward.flush();
    backward.flush();
    return chunks;
}

QString followStreamText(const std::vector<CapturedPacket>& packets, const Packet& selected) {
    if (!selected.hasTCP) {
        return QCoreApplication::translate("MainWindow", "Selected packet does not contain TCP.");
    }

    QStringList lines;
    for (const StreamChunk& chunk : reassembleTcpStream(packets, selected)) {
        lines << (chunk.forward ? QStringLiteral("A → B") : QStringLiteral("B → A"));
        if (chunk.missingBefore > 0) {
            lines << QCoreApplication::translate("MainWindow", "[%1 bytes missing from the capture]")
                         .arg(chunk.missingBefore);
        }
        lines << QString::fromLatin1(reinterpret_cast<const char*>(chunk.data.data()),
                                     static_cast<qsizetype>(chunk.data.size()));
    }
    return lines.join('\n');
}
