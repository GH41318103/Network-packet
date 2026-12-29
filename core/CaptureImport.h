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

// Reads PCAP and PCAPNG files, detecting the format from the content.
// Timestamps are reduced to microseconds. Does not need Npcap.
ImportResult readCapture(QIODevice& device, const ImportLimits& limits = {});
