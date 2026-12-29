#include "CaptureStatistics.h"
#include "PacketAnalysis.h"
#include "PacketParser.h"

#include <QtTest>

#include <string>
#include <vector>

using Bytes = std::vector<uint8_t>;

namespace {

Bytes operator+(Bytes left, const Bytes& right) {
    left.insert(left.end(), right.begin(), right.end());
    return left;
}

Bytes text(const std::string& value) {
    return Bytes(value.begin(), value.end());
}

Bytes u16(size_t value) {
    return {static_cast<uint8_t>(value >> 8), static_cast<uint8_t>(value)};
}

Bytes ethernet(uint16_t etherType) {
    return Bytes{2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2} + u16(etherType);
}

// 192.168.1.10 -> 10.0.0.1
Bytes ipv4(uint8_t protocol, const Bytes& payload) {
    return Bytes{0x45, 0} + u16(20 + payload.size()) +
           Bytes{0, 0, 0, 0, 64, protocol, 0, 0, 192, 168, 1, 10, 10, 0, 0, 1} + payload;
}

// fe80::1 -> fe80::2
Bytes ipv6(uint8_t nextHeader, const Bytes& payload) {
    Bytes source(16, 0);
    source[0] = 0xFE;
    source[1] = 0x80;
    Bytes destination = source;
    source[15] = 1;
    destination[15] = 2;
    return Bytes{0x60, 0, 0, 0} + u16(payload.size()) + Bytes{nextHeader, 64} + source +
           destination + payload;
}

Bytes tcp(uint16_t source, uint16_t destination, const Bytes& payload = {}) {
    return u16(source) + u16(destination) +
           Bytes{0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x10, 0, 0, 0, 0, 0, 0} + payload;
}

Bytes udp(uint16_t source, uint16_t destination, const Bytes& payload = {}) {
    return u16(source) + u16(destination) + u16(8 + payload.size()) + Bytes{0, 0} + payload;
}

Packet parse(const Bytes& bytes, int linkType = LinkType::Ethernet) {
    return PacketParser().parse(bytes, linkType);
}

Packet udpPacket(uint16_t source, uint16_t destination, const Bytes& payload = {}) {
    return parse(ethernet(0x0800) + ipv4(17, udp(source, destination, payload)));
}

Packet tcpPacket(uint16_t source, uint16_t destination, const Bytes& payload = {}) {
    return parse(ethernet(0x0800) + ipv4(6, tcp(source, destination, payload)));
}

// Response to "example.com" whose answers point back at the question name.
Bytes dnsResponse(uint16_t type, const Bytes& rdata) {
    return Bytes{0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0} + Bytes{7} + text("example") +
           Bytes{3} + text("com") + Bytes{0} + u16(type) + Bytes{0, 1} +
           Bytes{0xC0, 12} + u16(type) + Bytes{0, 1, 0, 0, 0, 60} + u16(rdata.size()) + rdata;
}

QStringList dnsDetails(const Bytes& message) {
    const Packet packet = udpPacket(53, 50000, message);
    return parseDnsDetails(packet.rawData, udpPayloadOffset(packet));
}

} // namespace

class PacketAnalysisTests : public QObject {
    Q_OBJECT

private slots:
    void parsesEthernet() {
        const Packet packet = tcpPacket(50000, 443);
        QVERIFY(packet.hasEthernet && packet.hasIPv4 && packet.hasTCP);
        QCOMPARE(sourceAddress(packet), QString("192.168.1.10"));
        QCOMPARE(destinationAddress(packet), QString("10.0.0.1"));
        QCOMPARE(packet.tcp.destinationPort, uint16_t(443));

        QVERIFY(parse(ethernet(0x86DD) + ipv6(17, udp(1, 2))).hasUDP);
    }

    void parsesLoopback() {
        const Packet v4 = parse(Bytes{2, 0, 0, 0} + ipv4(6, tcp(50000, 80, text("hi"))),
                                LinkType::Null);
        QVERIFY(!v4.hasEthernet);
        QVERIFY(v4.hasIPv4 && v4.hasTCP);
        QCOMPARE(sourceAddress(v4), QString("192.168.1.10"));
        QCOMPARE(tcpPayload(v4), text("hi"));

        const Packet v6 = parse(Bytes{23, 0, 0, 0} + ipv6(17, udp(1, 5353)), LinkType::Null);
        QVERIFY(v6.hasIPv6 && v6.hasUDP);
        QCOMPARE(v6.udp.destinationPort, uint16_t(5353));
    }

    void parsesRawIp() {
        QVERIFY(parse(ipv4(6, tcp(1, 2)), 12).hasTCP);
        QVERIFY(parse(ipv6(6, tcp(1, 2)), 101).hasTCP);
    }

    void unknownLinkTypeIsNotDecoded() {
        const Packet packet = parse(ethernet(0x0800) + ipv4(6, tcp(1, 2)), 105);
        QVERIFY(!packet.hasEthernet && !packet.hasIPv4 && !packet.hasTCP);
        QCOMPARE(protocolName(packet), QString("Raw"));
    }

    void truncatedPacketsAreSafe() {
        const std::vector<std::pair<int, Bytes>> samples{
            {LinkType::Ethernet, ethernet(0x0800) + ipv4(6, tcp(1, 2, text("data")))},
            {LinkType::Ethernet, ethernet(0x86DD) + ipv6(17, udp(1, 2))},
            {LinkType::Ethernet, ethernet(0x0806) + Bytes(28, 0)},
            {LinkType::Null, Bytes{2, 0, 0, 0} + ipv4(17, udp(1, 2))},
            {101, ipv4(6, tcp(1, 2))}};
        for (const auto& [linkType, bytes] : samples) {
            for (size_t length = 0; length <= bytes.size(); ++length) {
                const Packet packet = parse(Bytes(bytes.begin(), bytes.begin() + length), linkType);
                QVERIFY(tcpPayload(packet).size() <= length);
            }
        }
    }

    void pcapLinkTypes() {
        QCOMPARE(pcapFileLinkType(LinkType::Null), 0u);
        QCOMPARE(pcapFileLinkType(LinkType::Ethernet), 1u);
        QCOMPARE(pcapFileLinkType(12), 101u);
    }

    void tcpPayloadExcludesPadding() {
        // A bare ACK is 54 bytes and is padded to the 60-byte Ethernet minimum.
        const Bytes ack = ethernet(0x0800) + ipv4(6, tcp(1, 2));
        QVERIFY(tcpPayload(parse(ack + Bytes(6, 0))).empty());

        const Bytes data = ethernet(0x0800) + ipv4(6, tcp(1, 2, text("abc")));
        QCOMPARE(tcpPayload(parse(data + Bytes(3, 0))), text("abc"));

        const Bytes data6 = ethernet(0x86DD) + ipv6(6, tcp(1, 2, text("abc")));
        QCOMPARE(tcpPayload(parse(data6 + Bytes(3, 0))), text("abc"));
    }

    void tcpPayloadWithOffloadedLength() {
        Bytes bytes = ethernet(0x0800) + ipv4(6, tcp(1, 2, text("abc")));
        bytes[16] = bytes[17] = 0;
        QCOMPARE(tcpPayload(parse(bytes)), text("abc"));
    }

    void displayFilter_data() {
        QTest::addColumn<QString>("filter");
        QTest::addColumn<QString>("expected"); // Names of the packets that must match.

        QTest::newRow("empty") << "" << "dns mdns icmp https text arp";
        QTest::newRow("dns") << "dns" << "dns mdns";
        QTest::newRow("mdns") << "mdns" << "dns mdns";
        QTest::newRow("icmp") << "icmp" << "icmp";
        QTest::newRow("tcp") << "TCP" << "https text";
        QTest::newRow("udp") << "udp" << "dns mdns";
        QTest::newRow("arp") << "arp" << "arp";
        QTest::newRow("ipv4") << "ipv4" << "dns mdns icmp https text";
        QTest::newRow("or") << "icmp, dns" << "dns mdns icmp";
        // The "text" packet carries "443" in its payload but does not use the port.
        QTest::newRow("port") << "port 443" << "https";
        QTest::newRow("port=") << "port=443" << "https";
        QTest::newRow("and") << "tcp port 443" << "https";
        QTest::newRow("and mismatch") << "udp port 443" << "";
        QTest::newRow("bad port") << "port abc" << "";
        QTest::newRow("missing value") << "tcp port" << "https text";
        QTest::newRow("src") << "src 192.168.1.10" << "dns mdns icmp https text";
        QTest::newRow("src is not dst") << "src 10.0.0.1" << "";
        QTest::newRow("dst") << "dst 10.0.0.1" << "dns mdns icmp https text";
        QTest::newRow("host exact") << "host 192.168.1.1" << "";
        QTest::newRow("host partial") << "host 192.168.1." << "dns mdns icmp https text";
        QTest::newRow("contains") << "contains Order-443" << "text";
        QTest::newRow("free text") << "order" << "text";
    }

    void displayFilter() {
        QFETCH(QString, filter);
        QFETCH(QString, expected);
        const std::vector<std::pair<QString, Packet>> packets{
            {"dns", udpPacket(50000, 53)},
            {"mdns", udpPacket(5353, 5353)},
            {"icmp", parse(ethernet(0x0800) + ipv4(1, Bytes(8, 0)))},
            {"https", tcpPacket(50000, 443)},
            {"text", tcpPacket(50000, 80, text("order-443"))},
            {"arp", parse(ethernet(0x0806) + Bytes(28, 0))}};

        QStringList matched;
        for (const auto& [name, packet] : packets) {
            if (displayFilterMatches(packet, filter)) matched << name;
        }
        QCOMPARE(matched.join(' '), expected);
    }

    void dnsCompressedNames() {
        const QStringList a = dnsDetails(dnsResponse(1, {93, 184, 216, 34}));
        QCOMPARE(a.size(), 4);
        QCOMPARE(a[2], QString("Question: example.com A class=1"));
        QCOMPARE(a[3], QString("Answer: example.com A ttl=60 93.184.216.34"));

        // Record data: "www" followed by a pointer to "example.com".
        const QStringList cname = dnsDetails(dnsResponse(5, Bytes{3} + text("www") + Bytes{0xC0, 12}));
        QCOMPARE(cname.last(), QString("Answer: example.com CNAME ttl=60 www.example.com"));

        const QStringList srv = dnsDetails(dnsResponse(33, Bytes{0, 1, 0, 2, 0, 80, 0xC0, 12}));
        QCOMPARE(srv.last(), QString("Answer: example.com SRV ttl=60 1 2 80 example.com"));
    }

    void statisticsAccumulate() {
        CaptureStatistics statistics;
        statistics.add(tcpPacket(1, 2), 100);
        statistics.add(tcpPacket(1, 2), 50);
        statistics.add(udpPacket(1, 2), 30);
        QCOMPARE(statistics.packets(), 3);
        QCOMPARE(statistics.bytes(), 180);
        const std::map<QString, qint64> expected{{"TCP", 2}, {"UDP", 1}};
        QCOMPARE(statistics.protocolCounts(), expected);
        QCOMPARE(statistics.packetsPerSecond(500), 6);
        QCOMPARE(statistics.bytesPerSecond(500), 360);
        QCOMPARE(statistics.packetsPerSecond(0), 3000); // No division by zero.
    }

    void statisticsRatePeriods() {
        CaptureStatistics statistics;
        for (int i = 0; i < 10; ++i) statistics.add(tcpPacket(1, 2), 100);

        // A second run keeps the totals, but its rate ignores earlier packets.
        statistics.startRate(0);
        QCOMPARE(statistics.packetsPerSecond(1000), 0);
        statistics.add(udpPacket(1, 2), 40);
        QCOMPARE(statistics.packets(), 11);
        QCOMPARE(statistics.packetsPerSecond(1000), 1);
        QCOMPARE(statistics.bytesPerSecond(1000), 40);

        // Clearing two seconds into the run measures from that point on.
        statistics.clear(2000);
        QCOMPARE(statistics.packets(), 0);
        QVERIFY(statistics.protocolCounts().empty());
        statistics.add(udpPacket(1, 2), 40);
        QCOMPARE(statistics.packetsPerSecond(3000), 1);
    }

    void malformedDnsIsSafe() {
        // A name that points at itself must not loop forever.
        const Bytes loop{0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 12, 0, 1, 0, 1};
        QCOMPARE(dnsDetails(loop).size(), 2);

        const Bytes message = dnsResponse(1, {1, 2, 3, 4});
        for (size_t length = 0; length < message.size(); ++length) {
            QVERIFY(dnsDetails(Bytes(message.begin(), message.begin() + length)).size() < 5);
        }
    }
};

QTEST_APPLESS_MAIN(PacketAnalysisTests)
#include "tst_packetanalysis.moc"
