#include "CaptureExport.h"
#include "CaptureImport.h"
#include "CaptureStatistics.h"
#include "PacketAnalysis.h"
#include "PacketInfo.h"
#include "PacketRetention.h"
#include "PacketParser.h"
#include "TcpStream.h"

#include <QtTest>

#include <functional>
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

CapturedPacket captured(const Packet& packet) {
    const uint32_t size = static_cast<uint32_t>(packet.rawData.size());
    return {packet, 1700000000, 123456, size, size};
}

constexpr uint8_t SYN = 0x02;
constexpr uint8_t ACK = 0x10;

// A segment between a client (port 5000) and a server (port 80).
CapturedPacket segment(bool fromClient, uint32_t sequence, const std::string& data,
                       uint32_t acknowledgement = 0, uint8_t flags = ACK) {
    Bytes bytes = ethernet(0x0800) +
                  ipv4(6, tcp(fromClient ? 5000 : 80, fromClient ? 80 : 5000, text(data)));
    if (!fromClient) {
        std::swap_ranges(bytes.begin() + 26, bytes.begin() + 30, bytes.begin() + 30);
    }
    for (int i = 0; i < 4; ++i) {
        bytes[38 + i] = static_cast<uint8_t>(sequence >> (24 - 8 * i));
        bytes[42 + i] = static_cast<uint8_t>(acknowledgement >> (24 - 8 * i));
    }
    bytes[47] = flags;
    return captured(parse(bytes));
}

// For example "> hello | < [3]world": 3 bytes are missing before "world".
QString conversation(const std::vector<CapturedPacket>& packets, size_t selected = 0) {
    QStringList parts;
    for (const StreamChunk& chunk : reassembleTcpStream(packets, packets[selected].packet)) {
        QString part = chunk.forward ? "> " : "< ";
        if (chunk.missingBefore > 0) part += QString("[%1]").arg(chunk.missingBefore);
        parts << part + QString::fromStdString(std::string(chunk.data.begin(), chunk.data.end()));
    }
    return parts.join(" | ");
}

// Accepts a limited number of bytes, like a disk that fills up.
class FullDevice : public QIODevice {
public:
    explicit FullDevice(qint64 capacity) : capacity(capacity) {
        open(QIODevice::WriteOnly | QIODevice::Unbuffered);
    }

protected:
    qint64 readData(char*, qint64) override { return -1; }
    qint64 writeData(const char*, qint64 size) override {
        if (size > capacity) return -1;
        capacity -= size;
        return size;
    }

private:
    qint64 capacity;
};

QByteArray u32(uint32_t value, bool bigEndian) {
    QByteArray bytes(4, 0);
    bigEndian ? qToBigEndian(value, bytes.data()) : qToLittleEndian(value, bytes.data());
    return bytes;
}

QByteArray pcapHeader(uint32_t magic, uint32_t linkType, bool bigEndian) {
    const QByteArray version = bigEndian ? QByteArray("\0\2\0\4", 4) : QByteArray("\2\0\4\0", 4);
    return u32(magic, bigEndian) + version + QByteArray(8, 0) + u32(65535, bigEndian) +
           u32(linkType, bigEndian);
}

QByteArray pcapRecord(uint32_t seconds, uint32_t fraction, const Bytes& data, bool bigEndian) {
    const uint32_t size = static_cast<uint32_t>(data.size());
    return u32(seconds, bigEndian) + u32(fraction, bigEndian) + u32(size, bigEndian) +
           u32(size + 10, bigEndian) +
           QByteArray(reinterpret_cast<const char*>(data.data()), static_cast<qsizetype>(size));
}

ImportResult import(QByteArray data, const ImportLimits& limits = {}) {
    QBuffer buffer(&data);
    buffer.open(QIODevice::ReadOnly);
    return readCapture(buffer, limits);
}

QByteArray u16(uint16_t value, bool bigEndian) {
    QByteArray bytes(2, 0);
    bigEndian ? qToBigEndian(value, bytes.data()) : qToLittleEndian(value, bytes.data());
    return bytes;
}

QByteArray padded(QByteArray data) {
    return data.append(QByteArray((4 - data.size() % 4) % 4, 0));
}

QByteArray toQt(const Bytes& data) {
    return QByteArray(reinterpret_cast<const char*>(data.data()), static_cast<qsizetype>(data.size()));
}

QByteArray block(uint32_t type, const QByteArray& body, bool bigEndian = false) {
    const QByteArray length = u32(static_cast<uint32_t>(padded(body).size() + 12), bigEndian);
    return u32(type, bigEndian) + length + padded(body) + length;
}

QByteArray sectionBlock(bool bigEndian = false) {
    return block(0x0A0D0D0A, u32(0x1A2B3C4D, bigEndian) + u16(1, bigEndian) + u16(0, bigEndian) +
                                 QByteArray(8, '\xFF'), bigEndian);
}

QByteArray option(uint16_t code, const QByteArray& value, bool bigEndian = false) {
    return u16(code, bigEndian) + u16(static_cast<uint16_t>(value.size()), bigEndian) + padded(value);
}

QByteArray interfaceBlock(uint16_t linkType, const QByteArray& options = {}, bool bigEndian = false,
                          uint32_t snapshotLength = 0) {
    return block(1, u16(linkType, bigEndian) + QByteArray(2, 0) + u32(snapshotLength, bigEndian) +
                        options, bigEndian);
}

QByteArray enhancedPacket(uint32_t interface, uint64_t timestamp, const Bytes& data,
                          const QByteArray& options = {}, bool bigEndian = false) {
    const uint32_t size = static_cast<uint32_t>(data.size());
    return block(6, u32(interface, bigEndian) + u32(static_cast<uint32_t>(timestamp >> 32), bigEndian) +
                        u32(static_cast<uint32_t>(timestamp), bigEndian) + u32(size, bigEndian) +
                        u32(size + 10, bigEndian) + padded(toQt(data)) + options, bigEndian);
}

const Bytes sampleFrame = ethernet(0x0800) + ipv4(17, udp(1, 53, text("abc"))); // 45 bytes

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

    void laterFragmentsHaveNoTransportHeader() {
        for (const uint8_t protocol : {6, 17}) {
            Bytes bytes = ethernet(0x0800) + ipv4(protocol, tcp(1234, 80, text("data")));
            bytes[20] = 0x20; // More fragments, offset 0.
            const Packet first = parse(bytes);
            QVERIFY(first.hasTCP || first.hasUDP);
            QVERIFY(first.ipv4.isFragment());

            bytes[20] = 0x00;
            bytes[21] = 185; // Last fragment, offset 1480.
            const Packet last = parse(bytes);
            QVERIFY(last.hasIPv4 && !last.hasTCP && !last.hasUDP);
            QCOMPARE(last.ipv4.fragmentOffset, uint16_t(1480));
            QCOMPARE(protocolName(last), QString("IPv4"));
            QVERIFY(last.summary().find("fragment offset=1480") != std::string::npos);
            QVERIFY(!displayFilterMatches(last, "port 80"));
        }
        Bytes bytes = ethernet(0x0800) + ipv4(6, tcp(1234, 80));
        bytes[20] = 0x40; // "Don't fragment" is not a fragment.
        QVERIFY(parse(bytes).hasTCP && !parse(bytes).ipv4.isFragment());
    }

    void streamFollowsConversationOrder() {
        const std::vector<CapturedPacket> packets{
            segment(true, 99, "", 0, SYN),       segment(false, 499, "", 100, SYN | ACK),
            segment(true, 100, "GET ", 500),     segment(true, 104, "/a", 500),
            segment(false, 500, "one", 106),     segment(true, 106, "GET /b", 503),
            segment(false, 503, "two", 112),     captured(tcpPacket(5000, 81, text("other")))};
        QCOMPARE(conversation(packets), QString("> GET /a | < one | > GET /b | < two"));
        QCOMPARE(conversation(packets, 4), QString("< GET /a | > one | < GET /b | > two"));
        QVERIFY(followStreamText(packets, packets[0].packet).startsWith("A → B\nGET /a\nB → A\none"));
    }

    void streamDropsRetransmissions() {
        QCOMPARE(conversation({segment(true, 100, "abc"), segment(true, 100, "abc"),
                               segment(true, 101, "bcde"), segment(true, 104, "e"),
                               segment(true, 105, "f")}),
                 QString("> abcdef"));
    }

    void streamReordersSegments() {
        QCOMPARE(conversation({segment(true, 99, "", 0, SYN), segment(true, 106, "ghi"),
                               segment(true, 103, "def"), segment(true, 100, "abc")}),
                 QString("> abcdefghi"));
    }

    void streamMarksGaps() {
        // The server acknowledges "xyz", so the 2 bytes before it were only missed by the
        // capture. The gap must appear before the reply, not at the end.
        QCOMPARE(conversation({segment(true, 100, "abc"), segment(true, 105, "xyz"),
                               segment(false, 500, "ok", 108), segment(true, 108, "end", 502)}),
                 QString("> abc | > [2]xyz | < ok | > end"));
        QCOMPARE(conversation({segment(true, 100, "abc"), segment(true, 105, "xyz")}),
                 QString("> abc | > [2]xyz"));
    }

    void streamHandlesSequenceWrap() {
        QCOMPARE(conversation({segment(true, 0xFFFFFFFE, "abc"), segment(true, 4, "gh"),
                               segment(true, 1, "def")}),
                 QString("> abcdefgh"));
    }

    void streamScalesWithManyPendingSegments() {
        // One-sided capture with a gap: nothing can be output until the end.
        constexpr uint32_t count = 50000;
        std::vector<CapturedPacket> packets{segment(true, 0, "a")};
        for (uint32_t i = 0; i < count; ++i) {
            packets.push_back(segment(true, 10 + (count - 1 - i) * 2, "bc"));
        }
        QElapsedTimer timer;
        timer.start();
        const std::vector<StreamChunk> chunks = reassembleTcpStream(packets, packets[0].packet);
        QVERIFY2(timer.elapsed() < 5000, "Reassembly time must not grow quadratically");
        QCOMPARE(chunks.size(), size_t(2));
        QCOMPARE(chunks[1].missingBefore, size_t(9));
        QCOMPARE(chunks[1].data.size(), size_t(count * 2));
    }

    void streamHandlesReusedPorts() {
        QCOMPARE(conversation({segment(true, 99, "", 0, SYN), segment(true, 100, "first"),
                               segment(true, 9, "", 0, SYN), segment(true, 9, "", 0, SYN),
                               segment(true, 10, "second")}),
                 QString("> firstsecond"));
    }

    void formatsTimeWithDate() {
        CapturedPacket packet;
        const QDateTime time(QDate(2024, 3, 5), QTime(7, 8, 9)); // Local time
        packet.timestampSeconds = time.toSecsSinceEpoch();
        packet.timestampMicroseconds = 45999;
        QCOMPARE(formatTime(packet), QString("2024-03-05 07:08:09.045"));
    }

    void exportsPcap() {
        const std::vector<CapturedPacket> packets{segment(true, 1, "abc"), segment(true, 4, "d")};
        QBuffer buffer;
        buffer.open(QIODevice::WriteOnly);
        QVERIFY(writePcap(buffer, packets));
        const QByteArray data = buffer.data();
        QCOMPARE(data.size(), 24 + 16 + 57 + 16 + 55);
        QCOMPARE(data.left(4).toHex(), QByteArray("d4c3b2a1"));
        QCOMPARE(data.mid(20, 4).toHex(), QByteArray("01000000"));
        QCOMPARE(data.mid(40, 57),
                 QByteArray(reinterpret_cast<const char*>(packets[0].packet.rawData.data()), 57));
    }

    void exportsReportWriteErrors() {
        const std::vector<CapturedPacket> packets(500, segment(true, 1, "abc"));
        using Writer = std::function<bool(QIODevice&, const std::vector<CapturedPacket>&)>;
        const Writer log = [](QIODevice& device, const auto& list) { return writeLog(device, list); };
        const Writer csv = [](QIODevice& device, const auto& list) { return writeCsv(device, list); };
        for (const Writer& writer : {log, csv, Writer(writePcap)}) {
            QBuffer buffer;
            buffer.open(QIODevice::WriteOnly);
            QVERIFY(writer(buffer, packets));

            FullDevice exact(buffer.size());
            QVERIFY(writer(exact, packets));
            for (const qint64 capacity : {qint64(0), buffer.size() / 2, buffer.size() - 1}) {
                FullDevice full(capacity);
                QVERIFY(!writer(full, packets));
            }
        }
    }

    void detectsMixedLinkTypes() {
        const CapturedPacket ethernetPacket = segment(true, 1, "a");
        const CapturedPacket loopback = captured(parse(Bytes{2, 0, 0, 0}, LinkType::Null));
        QVERIFY(haveSameLinkType({ethernetPacket, ethernetPacket}));
        QVERIFY(!haveSameLinkType({ethernetPacket, loopback}));
    }

    void importsWhatWasExported() {
        const std::vector<CapturedPacket> packets{segment(true, 1, "abc"), segment(false, 4, "d")};
        QBuffer buffer;
        buffer.open(QIODevice::WriteOnly);
        QVERIFY(writePcap(buffer, packets));

        const ImportResult result = import(buffer.data());
        QVERIFY(result.error.isEmpty() && result.warning.isEmpty());
        QCOMPARE(result.packets.size(), size_t(2));
        for (size_t i = 0; i < packets.size(); ++i) {
            QCOMPARE(result.packets[i].packet.rawData, packets[i].packet.rawData);
            QCOMPARE(result.packets[i].packet.summary(), packets[i].packet.summary());
            QCOMPARE(result.packets[i].timestampSeconds, packets[i].timestampSeconds);
            QCOMPARE(result.packets[i].timestampMicroseconds, packets[i].timestampMicroseconds);
        }
    }

    void importsAllPcapVariants_data() {
        QTest::addColumn<bool>("bigEndian");
        QTest::addColumn<bool>("nanoseconds");
        QTest::newRow("little endian") << false << false;
        QTest::newRow("big endian") << true << false;
        QTest::newRow("little endian ns") << false << true;
        QTest::newRow("big endian ns") << true << true;
    }

    void importsAllPcapVariants() {
        QFETCH(bool, bigEndian);
        QFETCH(bool, nanoseconds);
        const Bytes family = bigEndian ? Bytes{0, 0, 0, 2} : Bytes{2, 0, 0, 0};
        const ImportResult result = import(
            pcapHeader(nanoseconds ? 0xA1B23C4D : 0xA1B2C3D4, 0, bigEndian) +
            pcapRecord(4000000000u, nanoseconds ? 123456789 : 123456,
                       family + ipv4(17, udp(1, 53)), bigEndian));
        QVERIFY(result.error.isEmpty() && result.warning.isEmpty());
        QCOMPARE(result.packets.size(), size_t(1));
        const CapturedPacket& packet = result.packets[0];
        QCOMPARE(packet.timestampSeconds, 4000000000LL);
        QCOMPARE(packet.timestampMicroseconds, 123456L);
        QCOMPARE(packet.originalLength, packet.capturedLength + 10);
        QCOMPARE(packet.packet.udp.destinationPort, uint16_t(53));
    }

    void importRejectsOtherFiles() {
        for (const QByteArray& data : {QByteArray(), QByteArray("abc"), QByteArray(100, 'x'),
                                       QByteArray("\x0A\x0D\x0D\x0A", 4),
                                       QByteArray("\x0A\x0D\x0D\x0A", 4) + QByteArray(40, 0)}) {
            const ImportResult result = import(data);
            QVERIFY(!result.error.isEmpty());
            QVERIFY(result.packets.empty());
        }
        const ImportResult empty = import(pcapHeader(0xA1B2C3D4, 1, false));
        QVERIFY(empty.error.isEmpty() && empty.warning.isEmpty() && empty.packets.empty());
    }

    void importKeepsPacketsBeforeDamage() {
        const QByteArray start = pcapHeader(0xA1B2C3D4, 1, false);
        const QByteArray record = pcapRecord(1, 2, ethernet(0x0800) + ipv4(6, tcp(1, 2)), false);
        for (qsizetype length = 1; length < record.size(); ++length) {
            const ImportResult result = import(start + record + record.left(length));
            QCOMPARE(result.packets.size(), size_t(1));
            QVERIFY(result.error.isEmpty() && !result.warning.isEmpty());
        }
        // An absurd length must not be allocated.
        QByteArray huge = record;
        huge.replace(8, 4, QByteArray(4, '\xFF'));
        QCOMPARE(import(start + record + huge).packets.size(), size_t(1));
    }

    void importHonorsLimits() {
        const Bytes data(100, 0);
        const QByteArray file = pcapHeader(0xA1B2C3D4, 1, false) + pcapRecord(1, 0, data, false) +
                                pcapRecord(2, 0, data, false) + pcapRecord(3, 0, data, false);
        QVERIFY(import(file, {3, 300}).warning.isEmpty());
        for (const ImportLimits& limits : {ImportLimits{2, 1000}, ImportLimits{10, 299}}) {
            const ImportResult result = import(file, limits);
            QCOMPARE(result.packets.size(), size_t(2));
            QVERIFY(!result.warning.isEmpty());
        }
    }

    void importsPcapng_data() {
        QTest::addColumn<bool>("bigEndian");
        QTest::newRow("little endian") << false;
        QTest::newRow("big endian") << true;
    }

    void importsPcapng() {
        QFETCH(bool, bigEndian);
        const ImportResult result = import(
            sectionBlock(bigEndian) + block(0x0BAD, "unknown", bigEndian) +
            interfaceBlock(1, option(2, "eth0", bigEndian) + option(0, {}, bigEndian), bigEndian) +
            enhancedPacket(0, 1700000000123456ULL, sampleFrame, option(1, "comment", bigEndian), bigEndian) +
            block(5, QByteArray(12, 0), bigEndian));
        QCOMPARE(result.error + result.warning, QString());
        QCOMPARE(result.packets.size(), size_t(1));
        const CapturedPacket& packet = result.packets[0];
        QCOMPARE(packet.packet.rawData, sampleFrame);
        QCOMPARE(packet.packet.udp.destinationPort, uint16_t(53));
        QCOMPARE(packet.timestampSeconds, 1700000000LL);
        QCOMPARE(packet.timestampMicroseconds, 123456L);
        QCOMPARE(packet.capturedLength, 45u);
        QCOMPARE(packet.originalLength, 55u);
    }

    void pcapngTimestampResolution_data() {
        QTest::addColumn<int>("resolution");
        QTest::addColumn<qulonglong>("timestamp");
        QTest::newRow("seconds") << 0 << 1700000000ULL;
        QTest::newRow("milliseconds") << 3 << 1700000000250ULL;
        QTest::newRow("nanoseconds") << 9 << 1700000000250000999ULL;
        QTest::newRow("binary") << (0x80 | 10) << (1700000000ULL << 10) + 256;
        QTest::newRow("binary fine") << (0x80 | 33) << (1700000000ULL << 33) + (1ULL << 31);
    }

    void pcapngTimestampResolution() {
        QFETCH(int, resolution);
        QFETCH(qulonglong, timestamp);
        const ImportResult result = import(
            sectionBlock() + interfaceBlock(1, option(9, QByteArray(1, static_cast<char>(resolution)))) +
            enhancedPacket(0, timestamp, sampleFrame));
        QCOMPARE(result.packets.size(), size_t(1));
        QCOMPARE(result.packets[0].timestampSeconds, 1700000000LL);
        QCOMPARE(result.packets[0].timestampMicroseconds, resolution == 0 ? 0L : 250000L);
    }

    void pcapngFineResolutionDoesNotOverflow() {
        for (const int resolution : {18, 19, 0x80 | 63}) {
            const uint64_t half = resolution == 18   ? 500000000000000000ULL
                                  : resolution == 19 ? 5000000000000000000ULL
                                                     : 1ULL << 62;
            const ImportResult result = import(
                sectionBlock() + interfaceBlock(1, option(9, QByteArray(1, static_cast<char>(resolution)))) +
                enhancedPacket(0, half, sampleFrame));
            QCOMPARE(result.packets.size(), size_t(1));
            QCOMPARE(result.packets[0].timestampMicroseconds, 500000L);
        }
    }

    void pcapngTimestampOffset() {
        const QByteArray offset = u32(static_cast<uint32_t>(-100), false) + QByteArray(4, '\xFF');
        const ImportResult result = import(sectionBlock() + interfaceBlock(1, option(14, offset)) +
                                           enhancedPacket(0, 1000000000, sampleFrame));
        QCOMPARE(result.packets.size(), size_t(1));
        QCOMPARE(result.packets[0].timestampSeconds, 900LL);
    }

    void pcapngInterfacesAndSections() {
        const Bytes loopback = Bytes{2, 0, 0, 0} + ipv4(17, udp(1, 53));
        const ImportResult result = import(
            sectionBlock() + interfaceBlock(1) + interfaceBlock(0) + enhancedPacket(1, 1, loopback) +
            enhancedPacket(0, 2, sampleFrame) +
            // A new section starts over, and may use another byte order.
            sectionBlock(true) + interfaceBlock(101, {}, true) +
            enhancedPacket(0, 3, ipv4(17, udp(1, 53)), {}, true));
        QCOMPARE(result.error + result.warning, QString());
        QCOMPARE(result.packets.size(), size_t(3));
        for (const CapturedPacket& packet : result.packets) QVERIFY(packet.packet.hasUDP);
        QCOMPARE(result.packets[0].packet.linkType, 0);
        QCOMPARE(result.packets[1].packet.linkType, 1);
        QCOMPARE(result.packets[2].packet.linkType, 101);

        // Interfaces of an earlier section are not valid in the next one.
        QVERIFY(!import(sectionBlock() + interfaceBlock(1) + sectionBlock() +
                        enhancedPacket(0, 1, sampleFrame)).warning.isEmpty());
    }

    void pcapngOlderPacketBlocks() {
        const QByteArray data = toQt(sampleFrame);
        const ImportResult result = import(
            sectionBlock() + interfaceBlock(1, {}, false, 45) +
            block(3, u32(45, false) + data) +             // Simple packet, padded
            block(3, u32(1000, false) + data) +           // Cut to the snapshot length
            block(2, u16(0, false) + u16(7, false) + u32(0, false) + u32(5000001, false) +
                         u32(45, false) + u32(45, false) + data));
        QCOMPARE(result.error + result.warning, QString());
        QCOMPARE(result.packets.size(), size_t(3));
        for (const CapturedPacket& packet : result.packets) {
            QCOMPARE(packet.packet.rawData, sampleFrame);
        }
        QCOMPARE(result.packets[1].originalLength, 1000u);
        QCOMPARE(result.packets[2].timestampSeconds, 5LL);
        QCOMPARE(result.packets[2].timestampMicroseconds, 1L);
    }

    void pcapngKeepsPacketsBeforeDamage() {
        const QByteArray start = sectionBlock() + interfaceBlock(1) + enhancedPacket(0, 1, sampleFrame);
        for (const QByteArray& next : {enhancedPacket(0, 2, sampleFrame), block(0x0BAD, QByteArray(40, 0)),
                                       interfaceBlock(1), sectionBlock()}) {
            for (qsizetype length = 1; length < next.size(); ++length) {
                const ImportResult result = import(start + next.left(length));
                QCOMPARE(result.packets.size(), size_t(1));
                QVERIFY(result.error.isEmpty() && !result.warning.isEmpty());
            }
        }

        // Corrupting any single byte must neither crash nor hang.
        const QByteArray file = start + enhancedPacket(0, 2, sampleFrame);
        for (qsizetype i = 0; i < file.size(); ++i) {
            for (const char value : {'\0', '\x7F', '\xFF'}) {
                QByteArray corrupt = file;
                corrupt[i] = value;
                QVERIFY(import(corrupt).packets.size() <= 2);
            }
        }
    }

    void pcapngHonorsLimits() {
        QByteArray file = sectionBlock() + interfaceBlock(1);
        for (int i = 0; i < 3; ++i) file += enhancedPacket(0, i, sampleFrame);
        QVERIFY(import(file, {3, 135}).warning.isEmpty());
        QCOMPARE(import(file, {2, 1000}).packets.size(), size_t(2));
        QCOMPARE(import(file, {10, 134}).packets.size(), size_t(2));
    }

    void infoTcp() {
        QCOMPARE(packetInfo(segment(true, 1, "", 0, SYN).packet), QString("5000 → 80 [SYN] Len=0"));
        QCOMPARE(packetInfo(segment(false, 1, "", 2, SYN | ACK).packet),
                 QString("80 → 5000 [SYN, ACK] Len=0"));
        QCOMPARE(packetInfo(segment(true, 1, "abc", 2, 0x19).packet),
                 QString("5000 → 80 [FIN, PSH, ACK] Len=3"));
        QCOMPARE(packetInfo(parse(ethernet(0x0800) + ipv4(6, tcp(1, 2)) + Bytes(6, 0))),
                 QString("1 → 2 [ACK] Len=0")); // Padding is not data.
    }

    void infoDns() {
        const auto info = [](const Bytes& message, uint16_t port = 53) {
            return packetInfo(udpPacket(port, 50000, message));
        };
        QCOMPARE(info(dnsResponse(1, {93, 184, 216, 34})),
                 QString("DNS response A example.com → 93.184.216.34"));
        Bytes address(16, 0);
        address[0] = 0xFE;
        address[1] = 0x80;
        address[15] = 1;
        QCOMPARE(info(dnsResponse(28, address)),
                 QString("DNS response AAAA example.com → FE80:0000:0000:0000:0000:0000:0000:0001"));
        QCOMPARE(info(dnsResponse(16, {2, 'h', 'i'})), QString("DNS response TXT example.com"));

        Bytes message = dnsResponse(1, {1, 2, 3, 4});
        message[2] = 0x01; // Query
        QCOMPARE(info(message), QString("DNS query A example.com"));
        message[2] = 0x81;
        message[3] = 0x83; // No such name
        message[7] = 0;    // No answers
        QCOMPARE(info(message), QString("DNS response A example.com [no such name]"));

        // mDNS responses carry answers without a question.
        const Bytes mdns = Bytes{0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 2, 'm', '%', 5} + text("local") +
                           Bytes{0, 0, 1, 0, 1, 0, 0, 0, 9, 0, 4, 10, 0, 0, 7};
        QCOMPARE(info(mdns, 5353), QString("mDNS response A m%.local → 10.0.0.7"));

        // Control characters in names must not reach the table or exported files.
        Bytes hostile = dnsResponse(1, {1, 2, 3, 4});
        hostile[13] = '\n';
        QCOMPARE(info(hostile), QString("DNS response A .xample.com → 1.2.3.4"));

        // Undecodable messages are shown as plain UDP.
        QCOMPARE(info({1, 2, 3}), QString("53 → 50000 Len=3"));
        for (size_t length = 0; length < message.size(); ++length) {
            QVERIFY(!info(Bytes(message.begin(), message.begin() + length)).isEmpty());
        }
    }

    void infoLimitsDnsAnswers() {
        Bytes message = dnsResponse(1, {1, 1, 1, 1});
        const Bytes answer(message.end() - 16, message.end());
        for (int i = 0; i < 4; ++i) message = message + answer;
        message[7] = 5;
        QCOMPARE(packetInfo(udpPacket(53, 1, message)),
                 QString("DNS response A example.com → 1.1.1.1, 1.1.1.1, 1.1.1.1 (+2 more)"));
    }

    void infoUdpAndArp() {
        QCOMPARE(packetInfo(udpPacket(50000, 1900, text("abcd"))), QString("50000 → 1900 Len=4"));
        const Bytes addresses = Bytes{2, 0, 0, 0, 0, 9, 10, 0, 0, 2, 0, 0, 0, 0, 0, 0, 10, 0, 0, 1};
        const auto arp = [&](uint8_t operation) {
            return parse(ethernet(0x0806) + Bytes{0, 1, 8, 0, 6, 4, 0, operation} + addresses);
        };
        QCOMPARE(packetInfo(arp(1)), QString("Who has 10.0.0.1? Tell 10.0.0.2"));
        QCOMPARE(packetInfo(arp(2)), QString("10.0.0.2 is at 02:00:00:00:00:09"));
        QCOMPARE(packetInfo(parse(ethernet(0x0806) + Bytes(28, 0))),
                 QString("Gratuitous ARP for 0.0.0.0"));
    }

    void infoIcmp() {
        const auto icmp = [](const Bytes& message) {
            return packetInfo(parse(ethernet(0x0800) + ipv4(1, message)));
        };
        QCOMPARE(icmp({8, 0, 0, 0, 0, 1, 1, 2}), QString("ICMP Echo request id=1 seq=258"));
        QCOMPARE(icmp({0, 0, 0, 0, 0, 1, 0, 7}), QString("ICMP Echo reply id=1 seq=7"));
        QCOMPARE(icmp({3, 3, 0, 0, 0, 0, 0, 0}), QString("ICMP Port unreachable"));
        QCOMPARE(icmp({42, 1}), QString("ICMP type=42 code=1"));
        QCOMPARE(icmp({}), QString("ICMP"));
        QCOMPARE(packetInfo(parse(ethernet(0x86DD) + ipv6(58, Bytes{135, 0, 0, 0, 0, 0, 0, 0} + Bytes(15, 0) + Bytes{5}))),
                 QString("ICMPv6 Neighbor solicitation for 0000:0000:0000:0000:0000:0000:0000:0005"));
    }

    void infoOther() {
        QCOMPARE(packetInfo(parse(ethernet(0x0800) + ipv4(47, {}))), QString("GRE"));
        QCOMPARE(packetInfo(parse(ethernet(0x0800) + ipv4(200, {}))), QString("IP protocol 200"));
        QCOMPARE(packetInfo(parse(ethernet(0x8100))), QString("VLAN tagged (0x8100)"));
        QCOMPARE(packetInfo(parse(ethernet(0x1234))), QString("EtherType 0x1234"));
        QCOMPARE(packetInfo(parse(Bytes(5, 0))), QString("5 bytes"));

        Bytes fragment = ethernet(0x0800) + ipv4(17, udp(1, 2));
        fragment[21] = 185;
        QCOMPARE(packetInfo(parse(fragment)), QString("UDP (fragment, offset 1480, last)"));
        fragment[20] = 0x20;
        fragment[21] = 0;
        QCOMPARE(packetInfo(parse(fragment)), QString("1 → 2 Len=0 (fragment, offset 0)"));
    }

    void filterFindsInfoText() {
        QVERIFY(displayFilterMatches(segment(true, 1, "", 0, SYN).packet, "[syn]"));
        QVERIFY(!displayFilterMatches(segment(true, 1, "", 0, ACK).packet, "[syn]"));
    }

    void exportsUseListNumbers() {
        const std::vector<CapturedPacket> packets(2, segment(true, 1, "abc"));
        QBuffer buffer;
        buffer.open(QIODevice::WriteOnly);
        QVERIFY(writeCsv(buffer, packets, 501));
        const QList<QByteArray> lines = buffer.data().split('\n');
        QVERIFY(lines[1].startsWith("501,"));
        QVERIFY(lines[2].startsWith("502,"));
    }

    void retentionLimitsPackets() {
        const std::vector<CapturedPacket> packets(100, segment(true, 1, "abc"));
        const int64_t size = memorySize(packets[0]);
        const int64_t bytes = 100 * size;
        QCOMPARE(packetsToDiscard(packets, bytes, {100, bytes}), size_t(0));
        QCOMPARE(packetsToDiscard(packets, bytes, {99, bytes}), size_t(10));     // 99 - 9 remain
        QCOMPARE(packetsToDiscard(packets, bytes, {10, bytes}), size_t(91));     // One large batch
        QCOMPARE(packetsToDiscard(packets, bytes, {1000, 50 * size}), size_t(55)); // 45 remain
        QCOMPARE(packetsToDiscard(packets, bytes, {1000, 1}), size_t(99)); // Never empties the list
        QCOMPARE(packetsToDiscard({}, 0, {1000, 1}), size_t(0));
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
