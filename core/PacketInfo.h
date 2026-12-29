#pragma once

#include "Packet.h"

#include <QString>

// One-line description of what a packet does, for the Info column and exports.
// Uses protocol terms, so it is not translated.
QString packetInfo(const Packet& packet);
