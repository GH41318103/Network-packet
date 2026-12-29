#pragma once

#include "CapturedPacket.h"

#include <QString>
#include <QtGlobal>

#include <cstddef>
#include <vector>

class QIODevice;

struct ImportLimits {
    size_t packets = 200000;
    qint64 bytes = 512LL * 1024 * 1024; // Captured bytes, which are kept in memory
};

struct ImportResult {
    std::vector<CapturedPacket> packets;
    QString error;   // The file could not be read at all.
    QString warning; // Only part of the file was read.
};

// Reads a classic PCAP file in either byte order, with microsecond or nanosecond
// timestamps. Does not need Npcap.
ImportResult readPcap(QIODevice& device, const ImportLimits& limits = {});
