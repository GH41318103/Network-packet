#pragma once

#include "CapturedPacket.h"

#include <QString>
#include <QtGlobal>

#include <vector>

class QIODevice;

QString formatTime(const CapturedPacket& packet);

// The writers return false if any part of the output could not be written.
// firstNumber is the number of the first packet, as shown in the packet list.
bool writeLog(QIODevice& device, const std::vector<CapturedPacket>& packets, qint64 firstNumber = 1);
bool writeCsv(QIODevice& device, const std::vector<CapturedPacket>& packets, qint64 firstNumber = 1);

// A classic PCAP file has one link type, so all packets must share it.
bool haveSameLinkType(const std::vector<CapturedPacket>& packets);
bool writePcap(QIODevice& device, const std::vector<CapturedPacket>& packets);
