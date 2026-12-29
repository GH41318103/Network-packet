#pragma once

#include "PacketAnalysis.h"

#include <QString>
#include <QtGlobal>

#include <algorithm>
#include <map>

// Running totals for the packet list, updated once per packet so that reading
// them never requires walking the list. Rates cover the period since startRate().
class CaptureStatistics {
public:
    void add(const Packet& packet, uint32_t capturedLength) {
        ++packetCount;
        byteCount += capturedLength;
        ++protocols[protocolName(packet)];
    }

    // Starts a new rate period at elapsedMs on the capture clock; totals are kept.
    void startRate(qint64 elapsedMs) {
        rateStartMs = elapsedMs;
        rateStartPackets = packetCount;
        rateStartBytes = byteCount;
    }

    // Empties the totals and starts a new rate period.
    void clear(qint64 elapsedMs) {
        packetCount = 0;
        byteCount = 0;
        protocols.clear();
        startRate(elapsedMs);
    }

    qint64 packets() const { return packetCount; }
    qint64 bytes() const { return byteCount; }
    const std::map<QString, qint64>& protocolCounts() const { return protocols; }

    qint64 packetsPerSecond(qint64 elapsedMs) const {
        return perSecond(packetCount - rateStartPackets, elapsedMs);
    }

    qint64 bytesPerSecond(qint64 elapsedMs) const {
        return perSecond(byteCount - rateStartBytes, elapsedMs);
    }

private:
    qint64 perSecond(qint64 amount, qint64 elapsedMs) const {
        return amount * 1000 / std::max<qint64>(1, elapsedMs - rateStartMs);
    }

    qint64 packetCount = 0;
    qint64 byteCount = 0;
    std::map<QString, qint64> protocols;
    qint64 rateStartMs = 0;
    qint64 rateStartPackets = 0;
    qint64 rateStartBytes = 0;
};
