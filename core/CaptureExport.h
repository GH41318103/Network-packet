#pragma once

#include "CapturedPacket.h"

#include <QString>

#include <vector>

class QIODevice;

QString formatTime(const CapturedPacket& packet);

// The writers return false if any part of the output could not be written.
bool writeLog(QIODevice& device, const std::vector<CapturedPacket>& packets);
bool writeCsv(QIODevice& device, const std::vector<CapturedPacket>& packets);

// A classic PCAP file has one link type, so all packets must share it.
bool haveSameLinkType(const std::vector<CapturedPacket>& packets);
bool writePcap(QIODevice& device, const std::vector<CapturedPacket>& packets);
