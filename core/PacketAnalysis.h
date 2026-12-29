#pragma once

#include "Packet.h"

#include <QString>
#include <QStringList>

#include <array>
#include <cstdint>
#include <vector>

// Packet formatting, filtering and decoding that does not depend on the UI or Npcap.

QString formatMac(const EthernetHeader::Address& address);
QString formatIPv4(uint32_t address);
QString formatIPv6(const std::array<uint8_t, 16>& address);
QString sourceAddress(const Packet& packet);
QString destinationAddress(const Packet& packet);
QString protocolName(const Packet& packet);

// Terms are ANDed; comma-separated alternatives are ORed.
bool displayFilterMatches(const Packet& packet, const QString& filter);

// offset is where the DNS message starts in bytes.
QStringList parseDnsDetails(const std::vector<uint8_t>& bytes, size_t offset);

// One-line description such as "query A example.com", or an empty string if the
// message cannot be decoded.
QString dnsInfo(const std::vector<uint8_t>& bytes, size_t offset);

size_t udpPayloadOffset(const Packet& packet);

// TCP payload without any link-layer padding.
std::vector<uint8_t> tcpPayload(const Packet& packet);

// Converts a pcap_datalink() value to the link type stored in a PCAP file.
uint32_t pcapFileLinkType(int linkType);
