#include "mainwindow.h"
#include "ui_mainwindow.h"

#include "CaptureExport.h"
#include "CaptureImport.h"
#include "PacketAnalysis.h"
#include "PacketInfo.h"
#include "PcapCapture.h"
#include "TcpStream.h"

#include <QAbstractItemView>
#include <QApplication>
#include <QClipboard>
#include <QColor>
#include <QCoreApplication>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QHeaderView>
#include <QItemSelectionModel>
#include <QMenu>
#include <QMessageBox>
#include <QPalette>
#include <QPushButton>
#include <QSaveFile>
#include <QSettings>
#include <QSortFilterProxyModel>
#include <QSpinBox>
#include <QStyle>
#include <QCheckBox>
#include <QComboBox>
#include <QTextCharFormat>
#include <QTextBlock>
#include <QTextCursor>
#include <QTextEdit>
#include <QTreeWidget>
#include <QTableView>
#include <QTimer>
#include <QThread>
#include <QEvent>

#include <atomic>
#include <algorithm>
#include <cstddef>
#include <iterator>
#include <mutex>
#include <set>
#include <tuple>
#include <utility>

namespace {

constexpr int FLUSH_INTERVAL_MS = 100;
constexpr int MIN_RETAINED_PACKETS = 1000;
constexpr int MAX_RETAINED_PACKETS = 1000000;

int retainedPacketsSetting(const QSettings& settings) {
    const int defaultValue = static_cast<int>(RetentionLimits().packets);
    return std::clamp(settings.value(QStringLiteral("capture/retainedPackets"), defaultValue).toInt(),
                      MIN_RETAINED_PACKETS, MAX_RETAINED_PACKETS);
}

QString formatDetail(const PcapCapture::CapturedPacket& capturedPacket) {
    const Packet& packet = capturedPacket.packet;
    QStringList lines;
    lines << QCoreApplication::translate("MainWindow", "Frame")
          << QCoreApplication::translate("MainWindow", "  Captured length: %1")
                 .arg(capturedPacket.capturedLength)
          << QCoreApplication::translate("MainWindow", "  Original length: %1")
                 .arg(capturedPacket.originalLength);

    if (packet.hasEthernet) {
        lines << QCoreApplication::translate("MainWindow", "Ethernet")
              << QStringLiteral("  %1").arg(QString::fromStdString(packet.ethernet.toString()));
    }
    if (packet.hasIPv4) {
        lines << QCoreApplication::translate("MainWindow", "IPv4")
              << QStringLiteral("  %1").arg(QString::fromStdString(packet.ipv4.toString()));
    }
    if (packet.hasIPv6) {
        lines << QCoreApplication::translate("MainWindow", "IPv6")
              << QStringLiteral("  %1").arg(QString::fromStdString(packet.ipv6.toString()));
    }
    if (packet.hasARP) {
        lines << QCoreApplication::translate("MainWindow", "ARP")
              << QStringLiteral("  %1").arg(QString::fromStdString(packet.arp.toString()));
    }
    if (packet.hasTCP) {
        lines << QCoreApplication::translate("MainWindow", "TCP")
              << QStringLiteral("  %1").arg(QString::fromStdString(packet.tcp.toString()));
    }
    if (packet.hasUDP) {
        lines << QCoreApplication::translate("MainWindow", "UDP")
              << QStringLiteral("  %1").arg(QString::fromStdString(packet.udp.toString()));
    }

    return lines.join('\n');
}

QString formatHex(const std::vector<uint8_t>& bytes) {
    QStringList lines;
    for (size_t offset = 0; offset < bytes.size(); offset += 16) {
        QString hex;
        QString ascii;
        for (size_t i = 0; i < 16; ++i) {
            const size_t index = offset + i;
            if (i == 8) {
                hex += ' ';
            }
            if (index < bytes.size()) {
                hex += QString("%1 ").arg(bytes[index], 2, 16, QChar('0')).toUpper();
                const uint8_t byte = bytes[index];
                ascii += (byte >= 32 && byte <= 126) ? QChar(byte) : QChar('.');
            } else {
                hex += QStringLiteral("   ");
                ascii += ' ';
            }
        }
        lines << QStringLiteral("%1  %2  %3")
                     .arg(offset, 4, 16, QChar('0'))
                     .arg(hex, -49)
                     .arg(ascii);
    }
    return lines.join('\n');
}

QString filterExpression(const QString& protocol) {
    if (protocol == QStringLiteral("TCP")) {
        return QStringLiteral("tcp");
    }
    if (protocol == QStringLiteral("UDP")) {
        return QStringLiteral("udp");
    }
    if (protocol == QStringLiteral("IPv4")) {
        return QStringLiteral("ip");
    }
    if (protocol == QStringLiteral("IPv6")) {
        return QStringLiteral("ip6");
    }
    if (protocol == QStringLiteral("ARP")) {
        return QStringLiteral("arp");
    }
    if (protocol == QStringLiteral("ICMP")) {
        return QStringLiteral("icmp");
    }
    if (protocol == QStringLiteral("ICMPv6")) {
        return QStringLiteral("icmp6");
    }
    return {};
}

void addDetailItem(QTreeWidgetItem* parent, const QString& field,
                   const QString& value, size_t offset, size_t length) {
    auto* item = new QTreeWidgetItem(parent);
    item->setText(0, field);
    item->setText(1, value);
    item->setData(0, Qt::UserRole, static_cast<qulonglong>(offset));
    item->setData(0, Qt::UserRole + 1, static_cast<qulonglong>(length));
}

void populateDetailTree(QTreeWidget* tree, const PcapCapture::CapturedPacket& captured) {
    tree->clear();
    const Packet& packet = captured.packet;
    const size_t networkOffset = packet.linkHeaderLength;

    auto* frame = new QTreeWidgetItem(tree);
    frame->setText(0, QCoreApplication::translate("MainWindow", "Frame"));
    frame->setText(1, QStringLiteral("%1 bytes").arg(captured.capturedLength));
    addDetailItem(frame, QCoreApplication::translate("MainWindow", "Captured length"),
                  QString::number(captured.capturedLength), 0, captured.capturedLength);
    addDetailItem(frame, QCoreApplication::translate("MainWindow", "Original length"),
                  QString::number(captured.originalLength), 0, captured.capturedLength);

    if (packet.hasEthernet) {
        auto* ethernet = new QTreeWidgetItem(tree);
        ethernet->setText(0, QCoreApplication::translate("MainWindow", "Ethernet"));
        addDetailItem(ethernet, QCoreApplication::translate("MainWindow", "Destination"), formatMac(packet.ethernet.destination), 0, 6);
        addDetailItem(ethernet, QCoreApplication::translate("MainWindow", "Source"), formatMac(packet.ethernet.source), 6, 6);
        addDetailItem(ethernet, QCoreApplication::translate("MainWindow", "EtherType"),
                      QStringLiteral("0x%1").arg(packet.ethernet.etherType, 4, 16, QChar('0')).toUpper(),
                      12, 2);
    }

    if (packet.hasIPv4) {
        auto* ipv4 = new QTreeWidgetItem(tree);
        ipv4->setText(0, QCoreApplication::translate("MainWindow", "IPv4"));
        addDetailItem(ipv4, QCoreApplication::translate("MainWindow", "Source"), formatIPv4(packet.ipv4.sourceAddress), networkOffset + 12, 4);
        addDetailItem(ipv4, QCoreApplication::translate("MainWindow", "Destination"), formatIPv4(packet.ipv4.destinationAddress), networkOffset + 16, 4);
        addDetailItem(ipv4, QCoreApplication::translate("MainWindow", "TTL"), QString::number(packet.ipv4.ttl), networkOffset + 8, 1);
        addDetailItem(ipv4, QCoreApplication::translate("MainWindow", "Protocol"), QString::number(packet.ipv4.protocol), networkOffset + 9, 1);
        if (packet.ipv4.isFragment()) {
            addDetailItem(ipv4, QCoreApplication::translate("MainWindow", "Fragment offset"), QString::number(packet.ipv4.fragmentOffset), networkOffset + 6, 2);
        }
    }

    if (packet.hasIPv6) {
        auto* ipv6 = new QTreeWidgetItem(tree);
        ipv6->setText(0, QCoreApplication::translate("MainWindow", "IPv6"));
        addDetailItem(ipv6, QCoreApplication::translate("MainWindow", "Source"), formatIPv6(packet.ipv6.sourceAddress), networkOffset + 8, 16);
        addDetailItem(ipv6, QCoreApplication::translate("MainWindow", "Destination"), formatIPv6(packet.ipv6.destinationAddress), networkOffset + 24, 16);
        addDetailItem(ipv6, QCoreApplication::translate("MainWindow", "Next header"), QString::number(packet.ipv6.nextHeader), networkOffset + 6, 1);
    }

    if (packet.hasTCP) {
        const size_t tcpOffset = packet.transportOffset();
        auto* tcp = new QTreeWidgetItem(tree);
        tcp->setText(0, QCoreApplication::translate("MainWindow", "TCP"));
        addDetailItem(tcp, QCoreApplication::translate("MainWindow", "Source port"), QString::number(packet.tcp.sourcePort), tcpOffset, 2);
        addDetailItem(tcp, QCoreApplication::translate("MainWindow", "Destination port"), QString::number(packet.tcp.destinationPort), tcpOffset + 2, 2);
        addDetailItem(tcp, QCoreApplication::translate("MainWindow", "Sequence"), QString::number(packet.tcp.sequenceNumber), tcpOffset + 4, 4);
        addDetailItem(tcp, QCoreApplication::translate("MainWindow", "Acknowledgement"), QString::number(packet.tcp.acknowledgementNumber), tcpOffset + 8, 4);
        addDetailItem(tcp, QCoreApplication::translate("MainWindow", "Flags"), QStringLiteral("0x%1").arg(packet.tcp.flags, 3, 16, QChar('0')).toUpper(),
                      tcpOffset + 12, 2);
    }

    if (packet.hasUDP) {
        const size_t udpOffset = packet.transportOffset();
        auto* udp = new QTreeWidgetItem(tree);
        udp->setText(0, QCoreApplication::translate("MainWindow", "UDP"));
        addDetailItem(udp, QCoreApplication::translate("MainWindow", "Source port"), QString::number(packet.udp.sourcePort), udpOffset, 2);
        addDetailItem(udp, QCoreApplication::translate("MainWindow", "Destination port"), QString::number(packet.udp.destinationPort), udpOffset + 2, 2);
        addDetailItem(udp, QCoreApplication::translate("MainWindow", "Length"), QString::number(packet.udp.length), udpOffset + 4, 2);

        if (packet.udp.sourcePort == 5353 || packet.udp.destinationPort == 5353 ||
            packet.udp.sourcePort == 53 || packet.udp.destinationPort == 53) {
            auto* dns = new QTreeWidgetItem(tree);
            dns->setText(0, QCoreApplication::translate("MainWindow", "DNS/mDNS"));
            const size_t payloadOffset = udpPayloadOffset(packet);
            const QStringList dnsLines = parseDnsDetails(packet.rawData, payloadOffset);
            for (const QString& line : dnsLines) {
                addDetailItem(dns, QCoreApplication::translate("MainWindow", "Record"), line, payloadOffset, 1);
            }
        }
    }

    if (packet.hasARP) {
        auto* arp = new QTreeWidgetItem(tree);
        arp->setText(0, QCoreApplication::translate("MainWindow", "ARP"));
        addDetailItem(arp, QCoreApplication::translate("MainWindow", "Operation"), QString::number(packet.arp.opcode), networkOffset + 6, 2);
        addDetailItem(arp, QCoreApplication::translate("MainWindow", "Sender IP"), formatIPv4(packet.arp.senderIp), networkOffset + 14, 4);
        addDetailItem(arp, QCoreApplication::translate("MainWindow", "Target IP"), formatIPv4(packet.arp.targetIp), networkOffset + 24, 4);
    }

    tree->expandAll();
}

} // namespace

class PacketTableModel final : public QAbstractTableModel {
public:
    PacketTableModel(std::vector<PcapCapture::CapturedPacket>* records,
                     QSet<qint64>* bookmarks,
                     QObject* parent = nullptr)
        : QAbstractTableModel(parent), records(records), bookmarks(bookmarks) {}

    int rowCount(const QModelIndex& parent = {}) const override {
        return parent.isValid() ? 0 : static_cast<int>(records->size());
    }

    int columnCount(const QModelIndex& parent = {}) const override {
        return parent.isValid() ? 0 : 7;
    }

    QVariant data(const QModelIndex& index, int role = Qt::DisplayRole) const override {
        if (!index.isValid() || index.row() < 0 ||
            index.row() >= static_cast<int>(records->size())) {
            return {};
        }

        const PcapCapture::CapturedPacket& packet = (*records)[index.row()];
        if (role == Qt::UserRole) {
            return index.row();
        }
        if (role == Qt::ToolTipRole) {
            return packetInfo(packet.packet) + '\n' + QString::fromStdString(packet.packet.summary());
        }
        if (role == Qt::DecorationRole && index.column() == 0 &&
            bookmarks->contains(packetNumber(index.row()))) {
            return QApplication::style()->standardIcon(QStyle::SP_DialogYesButton);
        }
        if (role == Qt::BackgroundRole) {
            const QString protocol = protocolName(packet.packet);
            const bool darkTheme =
                QApplication::palette().color(QPalette::Window).lightness() < 128;
            if (darkTheme) {
                if (protocol == "TCP") return QColor(35, 70, 90);
                if (protocol == "UDP") return QColor(35, 75, 55);
                if (protocol == "ARP") return QColor(90, 65, 35);
                if (protocol == "IPv6") return QColor(65, 45, 85);
                return QColor(55, 55, 55);
            }
            if (protocol == "TCP") return QColor(220, 239, 249);
            if (protocol == "UDP") return QColor(222, 243, 229);
            if (protocol == "ARP") return QColor(250, 237, 215);
            if (protocol == "IPv6") return QColor(239, 230, 250);
            return QColor(245, 245, 245);
        }
        if (role == Qt::ForegroundRole &&
            QApplication::palette().color(QPalette::Window).lightness() >= 128) {
            return QColor(35, 35, 35);
        }
        if (role != Qt::DisplayRole) {
            return {};
        }

        switch (index.column()) {
        case 0: return packetNumber(index.row());
        case 1: return formatTime(packet);
        case 2: return sourceAddress(packet.packet);
        case 3: return destinationAddress(packet.packet);
        case 4: return protocolName(packet.packet);
        case 5: return packet.capturedLength;
        case 6: return packetInfo(packet.packet);
        default: return {};
        }
    }

    QVariant headerData(int section, Qt::Orientation orientation,
                        int role = Qt::DisplayRole) const override {
        if (role != Qt::DisplayRole || orientation != Qt::Horizontal) {
            return {};
        }
        const QStringList headers{
            QCoreApplication::translate("MainWindow", "No."),
            QCoreApplication::translate("MainWindow", "Time"),
            QCoreApplication::translate("MainWindow", "Source"),
            QCoreApplication::translate("MainWindow", "Destination"),
            QCoreApplication::translate("MainWindow", "Protocol"),
            QCoreApplication::translate("MainWindow", "Length"),
            QCoreApplication::translate("MainWindow", "Info")};
        return section >= 0 && section < headers.size() ? headers[section] : QVariant{};
    }

    void retranslateHeaders() {
        emit headerDataChanged(Qt::Horizontal, 0, columnCount() - 1);
    }

    void refreshAppearance() {
        if (records->empty()) {
            return;
        }
        emit dataChanged(index(0, 0), index(static_cast<int>(records->size()) - 1, columnCount() - 1),
                         {Qt::BackgroundRole, Qt::ForegroundRole});
    }

    void appendPackets(std::vector<PcapCapture::CapturedPacket>&& packets) {
        if (packets.empty()) {
            return;
        }
        const int first = static_cast<int>(records->size());
        for (const PcapCapture::CapturedPacket& packet : packets) {
            bytes += memorySize(packet);
        }
        beginInsertRows({}, first, first + static_cast<int>(packets.size()) - 1);
        records->insert(records->end(), std::make_move_iterator(packets.begin()),
                        std::make_move_iterator(packets.end()));
        endInsertRows();
    }

    void discardOldest(size_t count) {
        if (count == 0) {
            return;
        }
        const auto end = records->begin() + static_cast<std::ptrdiff_t>(count);
        beginRemoveRows({}, 0, static_cast<int>(count) - 1);
        for (auto packet = records->begin(); packet != end; ++packet) {
            bytes -= memorySize(*packet);
        }
        records->erase(records->begin(), end);
        discarded += static_cast<qint64>(count);
        bookmarks->removeIf([this](qint64 number) { return number <= discarded; });
        endRemoveRows();
    }

    // Numbers stay the same when older packets are discarded.
    qint64 packetNumber(int row) const {
        return discarded + row + 1;
    }

    int64_t memoryUsage() const {
        return bytes;
    }

    void clear() {
        if (records->empty()) {
            return;
        }
        beginResetModel();
        records->clear();
        bookmarks->clear();
        discarded = 0;
        bytes = 0;
        endResetModel();
    }

    void bookmarkChanged(int packetIndex) {
        const QModelIndex cell = index(packetIndex, 0);
        emit dataChanged(cell, cell, {Qt::DecorationRole});
    }

private:
    std::vector<PcapCapture::CapturedPacket>* records;
    QSet<qint64>* bookmarks;
    qint64 discarded = 0; // Packets removed from the start of the list
    int64_t bytes = 0;
};

class PacketSortProxyModel final : public QSortFilterProxyModel {
public:
    PacketSortProxyModel(std::vector<PcapCapture::CapturedPacket>* records,
                         QObject* parent = nullptr)
        : QSortFilterProxyModel(parent), records(records) {}

    void setFilterText(const QString& text) {
        filterText = text.trimmed();
        // invalidateFilter() removes rejected rows range by range, which takes many
        // seconds on large files. Rebuilding the whole mapping does not.
        invalidate();
    }

protected:
    bool filterAcceptsRow(int sourceRow, const QModelIndex&) const override {
        if (filterText.isEmpty()) {
            return true;
        }
        if (sourceRow < 0 || sourceRow >= static_cast<int>(records->size())) {
            return false;
        }
        return displayFilterMatches((*records)[sourceRow].packet, filterText);
    }

    bool lessThan(const QModelIndex& left, const QModelIndex& right) const override {
        const PcapCapture::CapturedPacket& leftPacket = (*records)[left.row()];
        const PcapCapture::CapturedPacket& rightPacket = (*records)[right.row()];
        switch (left.column()) {
        case 0:
            return left.row() < right.row();
        case 1: // Compare the timestamps, which are more precise than the displayed time.
            return std::tie(leftPacket.timestampSeconds, leftPacket.timestampMicroseconds) <
                   std::tie(rightPacket.timestampSeconds, rightPacket.timestampMicroseconds);
        case 5:
            return leftPacket.capturedLength < rightPacket.capturedLength;
        default:
            return left.data(Qt::DisplayRole).toString() < right.data(Qt::DisplayRole).toString();
        }
    }

private:
    std::vector<PcapCapture::CapturedPacket>* records;
    QString filterText;
};

class CaptureWorker final : public QThread {
    Q_OBJECT

public:
    CaptureWorker(QString deviceName, int packetCount, QString filterExpression, QObject* parent = nullptr)
        : QThread(parent),
          deviceName(std::move(deviceName)),
          packetCount(packetCount),
          filterExpression(std::move(filterExpression)) {}

    void requestStop() {
        stopRequested.store(true);
        std::lock_guard<std::mutex> lock(captureMutex);
        if (capturePointer) {
            capturePointer->stopCapture();
        }
    }

    bool isStopRequested() const {
        return stopRequested.load();
    }

    // Empty if the capture succeeded. Only read this after the thread has finished.
    const QString& error() const {
        return errorMessage;
    }

    // Returns the packets captured since the previous call.
    std::vector<PcapCapture::CapturedPacket> takePackets() {
        std::vector<PcapCapture::CapturedPacket> packets;
        std::lock_guard<std::mutex> lock(pendingMutex);
        packets.swap(pendingPackets);
        return packets;
    }

signals:
    void captureStats(int received, int dropped, int interfaceDropped);

protected:
    void run() override {
        PcapCapture capture;
        capture.setPacketCallback([this](const PcapCapture::CapturedPacket& packet) {
            std::lock_guard<std::mutex> lock(pendingMutex);
            pendingPackets.push_back(packet);
        });

        if (!capture.openDevice(deviceName.toStdString(), filterExpression.toStdString())) {
            errorMessage = QString::fromLocal8Bit(capture.lastError().c_str());
        } else {
            // Publish the capture only once its handle is open, so requestStop()
            // never touches a handle that openDevice() is still changing.
            {
                std::lock_guard<std::mutex> lock(captureMutex);
                capturePointer = &capture;
            }
            if (stopRequested.load()) {
                capture.stopCapture();
            }
            if (!capture.capture(packetCount)) {
                errorMessage = QString::fromLocal8Bit(capture.lastError().c_str());
            }

            const PcapCapture::CaptureStats stats = capture.captureStats();
            emit captureStats(stats.received, stats.dropped, stats.interfaceDropped);
        }

        {
            std::lock_guard<std::mutex> lock(captureMutex);
            capturePointer = nullptr;
        }
    }

private:
    QString deviceName;
    int packetCount;
    QString filterExpression;
    QString errorMessage; // Npcap reports errors in the system code page, not UTF-8.
    std::atomic_bool stopRequested{false};
    std::mutex captureMutex;
    PcapCapture* capturePointer = nullptr;
    std::mutex pendingMutex;
    std::vector<PcapCapture::CapturedPacket> pendingPackets;
};

MainWindow::MainWindow(QWidget* parent)
    : QMainWindow(parent), ui(new Ui::MainWindow) {
    QSettings settings(QStringLiteral("NetworkPacket"), QStringLiteral("PacketCaptureAnalyzer"));
    const bool useTraditionalChinese =
        settings.value(QStringLiteral("ui/language"), QStringLiteral("en")).toString() ==
        QStringLiteral("zh_TW");
    retentionLimits.packets = static_cast<size_t>(retainedPacketsSetting(settings));
    applyTheme(settings.value(QStringLiteral("ui/theme"), QStringLiteral("dark")).toString());

    ui->setupUi(this);
    for (int index = 0; index < ui->protocolFilterComboBox->count(); ++index) {
        ui->protocolFilterComboBox->setItemData(index, ui->protocolFilterComboBox->itemText(index));
    }
    if (useTraditionalChinese) {
        if (translator.load(QStringLiteral(":/i18n/PacketCaptureAnalyzer_zh_TW.qm"))) {
            QApplication::installTranslator(&translator);
            translatorInstalled = true;
        } else {
            qWarning("Unable to load Traditional Chinese translations.");
        }
    }

    packetTableModel = new PacketTableModel(&packetRecords, &bookmarkedPackets, this);
    packetProxyModel = new PacketSortProxyModel(&packetRecords, this);
    packetProxyModel->setSourceModel(packetTableModel);
    packetProxyModel->setDynamicSortFilter(true);
    ui->packetTableView->setModel(packetProxyModel);
    ui->packetTableView->setSelectionBehavior(QAbstractItemView::SelectRows);
    ui->packetTableView->setSelectionMode(QAbstractItemView::SingleSelection);
    ui->packetTableView->setEditTriggers(QAbstractItemView::NoEditTriggers);
    ui->packetTableView->sortByColumn(0, Qt::AscendingOrder); // The default is descending.
    ui->packetTableView->setSortingEnabled(true);
    ui->packetTableView->setAlternatingRowColors(true);
    ui->packetTableView->setWordWrap(false);
    ui->packetTableView->verticalHeader()->setVisible(false);
    ui->packetTableView->horizontalHeader()->setStretchLastSection(true);
    ui->packetTableView->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Fixed);
    ui->packetTableView->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    ui->packetTableView->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    ui->packetTableView->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    ui->packetTableView->horizontalHeader()->setSectionResizeMode(4, QHeaderView::ResizeToContents);
    ui->packetTableView->horizontalHeader()->setSectionResizeMode(5, QHeaderView::ResizeToContents);
    ui->packetTableView->horizontalHeader()->setSectionResizeMode(6, QHeaderView::Stretch);
    ui->packetTableView->setContextMenuPolicy(Qt::CustomContextMenu);

    ui->mainVerticalLayout->setStretch(0, 0);
    ui->mainVerticalLayout->setStretch(1, 0);
    ui->mainVerticalLayout->setStretch(2, 1);
    ui->captureSettingsGroupBox->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Maximum);
    ui->captureSettingsGroupBox->setMaximumHeight(180);
    ui->outputGroupBox->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Expanding);
    ui->packetSplitter->setStretchFactor(0, 3);
    ui->packetSplitter->setStretchFactor(1, 2);
    ui->packetSplitter->setSizes({900, 300});

    connect(ui->refreshDevicesButton, &QPushButton::clicked, this, &MainWindow::refreshDevices);
    connect(ui->startCaptureButton, &QPushButton::clicked, this, &MainWindow::toggleCapture);
    connect(ui->settingsButton, &QPushButton::clicked, this, &MainWindow::openSettings);
    connect(ui->saveLogButton, &QPushButton::clicked, this, &MainWindow::saveLog);
    connect(ui->openPcapButton, &QPushButton::clicked, this, &MainWindow::openPcap);
    connect(ui->savePcapButton, &QPushButton::clicked, this, &MainWindow::savePcap);
    connect(ui->saveCsvButton, &QPushButton::clicked, this, &MainWindow::saveCsv);
    connect(ui->followStreamButton, &QPushButton::clicked, this, &MainWindow::followStream);
    connect(ui->bookmarkButton, &QPushButton::clicked, this, &MainWindow::toggleBookmark);
    connect(ui->applyDisplayFilterButton, &QPushButton::clicked,
            this, &MainWindow::applyDisplayFilter);
    connect(ui->displayFilterLineEdit, &QLineEdit::returnPressed,
            this, &MainWindow::applyDisplayFilter);
    connect(ui->findNextButton, &QPushButton::clicked, this, &MainWindow::findNext);
    connect(ui->searchLineEdit, &QLineEdit::returnPressed, this, &MainWindow::findNext);
    connect(ui->packetTableView->selectionModel(), &QItemSelectionModel::currentChanged,
            this, &MainWindow::showPacketDetails);
    connect(ui->packetTableView, &QWidget::customContextMenuRequested,
            this, &MainWindow::showContextMenu);
    connect(ui->detailTreeWidget, &QTreeWidget::currentItemChanged,
            this, [this](QTreeWidgetItem* current, QTreeWidgetItem*) {
                if (current) {
                    highlightHexRange();
                }
            });
    connect(ui->clearOutputButton, &QPushButton::clicked, this, &MainWindow::clearPackets);

    elapsedTimer = new QTimer(this);
    connect(elapsedTimer, &QTimer::timeout, this, &MainWindow::updateElapsed);
    flushTimer = new QTimer(this);
    connect(flushTimer, &QTimer::timeout, this, &MainWindow::flushPackets);

    refreshDevices();
}

MainWindow::~MainWindow() {
    if (activeWorker) {
        // Destroying a running QThread aborts the process.
        activeWorker->disconnect(this);
        activeWorker->requestStop();
        activeWorker->wait();
        activeWorker = nullptr;
    }
    if (translatorInstalled) {
        QApplication::removeTranslator(&translator);
    }
    delete ui;
}

void MainWindow::openSettings() {
    QDialog dialog(this);
    dialog.setWindowTitle(tr("Settings"));

    QSettings settings(QStringLiteral("NetworkPacket"), QStringLiteral("PacketCaptureAnalyzer"));
    QComboBox language;
    language.addItem(tr("English"), QStringLiteral("en"));
    language.addItem(tr("繁體中文"), QStringLiteral("zh_TW"));
    language.setCurrentIndex(
        std::max(0, language.findData(settings.value(QStringLiteral("ui/language"), QStringLiteral("en")))));

    QComboBox theme;
    theme.addItem(tr("Dark"), QStringLiteral("dark"));
    theme.addItem(tr("Light"), QStringLiteral("light"));
    theme.setCurrentIndex(
        std::max(0, theme.findData(settings.value(QStringLiteral("ui/theme"), QStringLiteral("dark")))));

    QSpinBox retainedPackets;
    retainedPackets.setRange(MIN_RETAINED_PACKETS, MAX_RETAINED_PACKETS);
    retainedPackets.setSingleStep(10000);
    retainedPackets.setGroupSeparatorShown(true);
    retainedPackets.setValue(retainedPacketsSetting(settings));
    retainedPackets.setToolTip(
        tr("The oldest packets are discarded when a capture exceeds this number or 512 MB."));

    auto* formLayout = new QFormLayout(&dialog);
    formLayout->addRow(tr("Language:"), &language);
    formLayout->addRow(tr("Theme:"), &theme);
    formLayout->addRow(tr("Packets to keep:"), &retainedPackets);

    auto* buttons = new QDialogButtonBox(
        QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
    buttons->button(QDialogButtonBox::Ok)->setText(tr("OK"));
    buttons->button(QDialogButtonBox::Cancel)->setText(tr("Cancel"));
    formLayout->addRow(buttons);
    connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);

    if (dialog.exec() != QDialog::Accepted) {
        return;
    }

    const QString selectedLanguage = language.currentData().toString();
    const QString selectedTheme = theme.currentData().toString();
    if (selectedLanguage == QStringLiteral("zh_TW")) {
        if (!translatorInstalled &&
            !translator.load(QStringLiteral(":/i18n/PacketCaptureAnalyzer_zh_TW.qm"))) {
            QMessageBox::warning(this, tr("Settings"), tr("Unable to load the selected language."));
            return;
        }
        if (!translatorInstalled) {
            QApplication::installTranslator(&translator);
            translatorInstalled = true;
        }
    } else if (translatorInstalled) {
        QApplication::removeTranslator(&translator);
        translatorInstalled = false;
    }

    settings.setValue(QStringLiteral("ui/language"), selectedLanguage);
    settings.setValue(QStringLiteral("ui/theme"), selectedTheme);
    settings.setValue(QStringLiteral("capture/retainedPackets"), retainedPackets.value());
    retentionLimits.packets = static_cast<size_t>(retainedPackets.value());
    settings.sync();
    if (settings.status() != QSettings::NoError) {
        QMessageBox::warning(this, tr("Settings"), tr("Settings could not be saved."));
    }

    applyTheme(selectedTheme);
    ui->statusLabel->setText(tr("Settings updated."));
    packetTableModel->refreshAppearance();
    updateStats();
}

void MainWindow::applyTheme(const QString& theme) {
    if (theme == QStringLiteral("light")) {
        QPalette palette = QApplication::style()->standardPalette();
        palette.setColor(QPalette::Window, QColor(245, 245, 245));
        palette.setColor(QPalette::WindowText, QColor(32, 32, 32));
        palette.setColor(QPalette::Base, QColor(255, 255, 255));
        palette.setColor(QPalette::AlternateBase, QColor(240, 240, 240));
        palette.setColor(QPalette::Text, QColor(32, 32, 32));
        palette.setColor(QPalette::Button, QColor(240, 240, 240));
        palette.setColor(QPalette::ButtonText, QColor(32, 32, 32));
        palette.setColor(QPalette::Highlight, QColor(45, 120, 200));
        palette.setColor(QPalette::HighlightedText, QColor(255, 255, 255));
        palette.setColor(QPalette::PlaceholderText, QColor(120, 120, 120));
        QApplication::setPalette(palette);
        return;
    }

    QPalette palette = QApplication::style()->standardPalette();
    palette.setColor(QPalette::Window, QColor(45, 45, 45));
    palette.setColor(QPalette::WindowText, QColor(235, 235, 235));
    palette.setColor(QPalette::Base, QColor(35, 35, 35));
    palette.setColor(QPalette::AlternateBase, QColor(48, 48, 48));
    palette.setColor(QPalette::Text, QColor(235, 235, 235));
    palette.setColor(QPalette::Button, QColor(53, 53, 53));
    palette.setColor(QPalette::ButtonText, QColor(235, 235, 235));
    palette.setColor(QPalette::Highlight, QColor(42, 130, 218));
    palette.setColor(QPalette::HighlightedText, QColor(255, 255, 255));
    palette.setColor(QPalette::PlaceholderText, QColor(160, 160, 160));
    palette.setColor(QPalette::ToolTipBase, QColor(55, 55, 55));
    palette.setColor(QPalette::ToolTipText, QColor(240, 240, 240));
    QApplication::setPalette(palette);
}

void MainWindow::changeEvent(QEvent* event) {
    if (event->type() == QEvent::LanguageChange && ui) {
        ui->retranslateUi(this);
        if (packetTableModel) {
            packetTableModel->retranslateHeaders();
            if (ui->packetTableView->currentIndex().isValid()) {
                showPacketDetails(ui->packetTableView->currentIndex(), QModelIndex());
            }
            updateStats();
        }
    }
    QMainWindow::changeEvent(event);
}

void MainWindow::refreshDevices() {
    ui->deviceComboBox->clear();

    std::string error;
    if (!PcapCapture::ensureLoaded(error)) {
        ui->startCaptureButton->setEnabled(false);
        ui->statusLabel->setText(
            tr("Npcap is not available. Install it from https://npcap.com and click Refresh Devices."));
        ui->statusLabel->setToolTip(QString::fromStdString(error));
        return;
    }
    ui->statusLabel->setToolTip({});

    const std::vector<PcapCapture::Device> devices = PcapCapture::listDevices(error);
    for (const PcapCapture::Device& device : devices) {
        const QString description = QString::fromStdString(device.description);
        const QString name = QString::fromStdString(device.name);
        ui->deviceComboBox->addItem(description + " - " + name, name);
    }

    ui->startCaptureButton->setEnabled(!devices.empty());
    if (!error.empty()) {
        ui->statusLabel->setText(tr("ERROR: ") + QString::fromLocal8Bit(error.c_str()));
    } else if (devices.empty()) {
        ui->statusLabel->setText(tr("No network devices found."));
    } else {
        ui->statusLabel->setText(tr("Select a device and start capture."));
    }
}

void MainWindow::toggleCapture() {
    if (activeWorker) {
        activeWorker->requestStop();
        ui->startCaptureButton->setText(tr("Stopping..."));
        ui->startCaptureButton->setEnabled(false);
        ui->statusLabel->setText(tr("Stop requested."));
        return;
    }

    if (ui->deviceComboBox->currentIndex() < 0) {
        ui->statusLabel->setText(tr("Select a network device first."));
        return;
    }

    const QString deviceName = ui->deviceComboBox->currentData().toString();
    const int packetCount = ui->captureCountSpinBox->value();
    QString filter = ui->bpfFilterLineEdit->text().trimmed();
    if (filter.isEmpty()) {
        filter = filterExpression(ui->protocolFilterComboBox->currentData().toString());
    }
    auto* worker = new CaptureWorker(deviceName, packetCount, filter, this);
    activeWorker = worker;

    connect(worker, &CaptureWorker::captureStats,
            this, &MainWindow::captureStats);
    connect(worker, &QThread::finished, this, &MainWindow::captureFinished);

    ui->startCaptureButton->setText(tr("Stop Capture"));
    ui->startCaptureButton->setEnabled(true);
    ui->refreshDevicesButton->setEnabled(false);
    ui->deviceComboBox->setEnabled(false);
    ui->captureCountSpinBox->setEnabled(false);
    ui->protocolFilterComboBox->setEnabled(false);
    ui->bpfFilterLineEdit->setEnabled(false);
    ui->settingsButton->setEnabled(false);
    ui->openPcapButton->setEnabled(false);
    ui->packetTableView->setSortingEnabled(false);
    ui->captureProgressBar->setMaximum(packetCount); // 0 shows a busy indicator.
    ui->captureProgressBar->setValue(0);
    packetsCapturedThisRun = 0;
    ui->statusLabel->setText(tr("Capturing packets..."));
    captureElapsed.start();
    statistics.startRate(0);
    elapsedTimer->start(250);
    flushTimer->start(FLUSH_INTERVAL_MS);
    worker->start();
}

void MainWindow::captureFinished() {
    flushTimer->stop();
    elapsedTimer->stop();
    flushPackets(); // Packets that arrived after the last timer tick.

    CaptureWorker* worker = activeWorker;
    finishedElapsedMs = captureElapsed.elapsed();
    activeWorker = nullptr;
    if (ui->captureProgressBar->maximum() == 0) { // Stop the busy indicator.
        ui->captureProgressBar->setMaximum(1);
        ui->captureProgressBar->setValue(1);
    }

    ui->startCaptureButton->setText(tr("Start Capture"));
    ui->startCaptureButton->setEnabled(ui->deviceComboBox->count() > 0);
    ui->refreshDevicesButton->setEnabled(true);
    ui->deviceComboBox->setEnabled(true);
    ui->captureCountSpinBox->setEnabled(true);
    ui->protocolFilterComboBox->setEnabled(true);
    ui->bpfFilterLineEdit->setEnabled(true);
    ui->settingsButton->setEnabled(true);
    ui->openPcapButton->setEnabled(true);
    ui->packetTableView->setSortingEnabled(true);
    ui->packetTableView->sortByColumn(0, Qt::AscendingOrder);
    if (!worker->error().isEmpty()) {
        ui->statusLabel->setText(tr("ERROR: ") + worker->error());
    } else {
        ui->statusLabel->setText(worker->isStopRequested() ? tr("Capture stopped.")
                                                           : tr("Capture finished."));
    }
    updateElapsed();
    worker->deleteLater();
}

void MainWindow::flushPackets() {
    if (!activeWorker) {
        return;
    }
    std::vector<PcapCapture::CapturedPacket> packets = activeWorker->takePackets();
    if (packets.empty()) {
        return;
    }

    for (const PcapCapture::CapturedPacket& packet : packets) {
        statistics.add(packet.packet, packet.capturedLength);
    }
    packetsCapturedThisRun += static_cast<qint64>(packets.size());
    hasUnsavedCapture = true;
    packetTableModel->appendPackets(std::move(packets));
    discardOldPackets();

    const int requested = ui->captureProgressBar->maximum();
    if (requested > 0) {
        ui->captureProgressBar->setValue(static_cast<int>(packetsCapturedThisRun));
    }
    if (!activeWorker->isStopRequested()) {
        ui->statusLabel->setText(
            requested > 0
                ? tr("Captured packet %1 of %2.").arg(packetsCapturedThisRun).arg(requested)
                : tr("Captured %1 packets.").arg(packetsCapturedThisRun));
    }
    if (ui->autoScrollCheckBox->isChecked()) {
        ui->packetTableView->scrollToBottom();
    }
    updateStats();
}

void MainWindow::discardOldPackets() {
    const size_t count =
        packetsToDiscard(packetRecords, packetTableModel->memoryUsage(), retentionLimits);
    if (count == 0) {
        return;
    }

    // If the selected packet goes away, keep showing its details instead of letting
    // the view select another packet.
    QTableView* view = ui->packetTableView;
    const QModelIndex current = packetProxyModel->mapToSource(view->currentIndex());
    if (current.isValid() && current.row() < static_cast<int>(count)) {
        view->setCurrentIndex({});
    }

    const QPersistentModelIndex top = view->indexAt(QPoint(0, 0));
    packetTableModel->discardOldest(count);
    if (!ui->autoScrollCheckBox->isChecked() && top.isValid()) {
        view->scrollTo(top, QAbstractItemView::PositionAtTop);
    }
}

void MainWindow::clearPackets() {
    flushPackets(); // Otherwise packets captured before the click would reappear.
    packetTableModel->clear();
    statistics.clear(elapsedMilliseconds());
    hasUnsavedCapture = false;
    ui->detailTreeWidget->clear();
    ui->hexTextEdit->clear();
    ui->streamTextEdit->clear();
    ui->captureProgressBar->setValue(0);
    capturedPacketsDropped = 0;
    updateStats();
}

void MainWindow::showPacketDetails(const QModelIndex& current, const QModelIndex&) {
    if (!current.isValid()) {
        return;
    }

    const QModelIndex sourceIndex = packetProxyModel->mapToSource(current);
    const int packetIndex = sourceIndex.data(Qt::UserRole).toInt();
    if (packetIndex < 0 || packetIndex >= static_cast<int>(packetRecords.size())) {
        return;
    }

    const PcapCapture::CapturedPacket& packet = packetRecords[packetIndex];
    populateDetailTree(ui->detailTreeWidget, packet);
    ui->hexTextEdit->setPlainText(formatHex(packet.packet.rawData));
    highlightHexRange();
}

void MainWindow::highlightHexRange() {
    ui->hexTextEdit->setExtraSelections({});
    QTreeWidgetItem* item = ui->detailTreeWidget->currentItem();
    if (!item) {
        return;
    }

    const size_t offset = item->data(0, Qt::UserRole).toULongLong();
    const size_t length = item->data(0, Qt::UserRole + 1).toULongLong();
    if (length == 0) {
        return;
    }

    QList<QTextEdit::ExtraSelection> selections;
    QTextCharFormat format;
    format.setBackground(QColor(255, 215, 0));
    format.setForeground(QColor(0, 0, 0));

    for (size_t byte = offset; byte < offset + length; ++byte) {
        const int line = static_cast<int>(byte / 16);
        const int column = static_cast<int>(byte % 16);
        const QTextBlock block = ui->hexTextEdit->document()->findBlockByNumber(line);
        if (!block.isValid()) {
            continue;
        }
        const int start = block.position() + 6 + column * 3 + (column >= 8 ? 1 : 0);
        QTextCursor cursor(ui->hexTextEdit->document());
        cursor.setPosition(start);
        cursor.setPosition(start + 2, QTextCursor::KeepAnchor);
        QTextEdit::ExtraSelection selection;
        selection.cursor = cursor;
        selection.format = format;
        selections.append(selection);
    }

    ui->hexTextEdit->setExtraSelections(selections);
}

void MainWindow::openPcap() {
    if (hasUnsavedCapture &&
        QMessageBox::question(this, tr("Open PCAP"),
                              tr("The captured packets have not been saved as PCAP and will be "
                                 "discarded. Continue?")) != QMessageBox::Yes) {
        return;
    }
    const QString fileName = QFileDialog::getOpenFileName(
        this, tr("Open PCAP"), {}, tr("Capture files (*.pcap *.pcapng *.cap);;All files (*)"));
    if (fileName.isEmpty()) {
        return;
    }

    QApplication::setOverrideCursor(Qt::WaitCursor);
    QFile file(fileName);
    ImportResult result;
    if (file.open(QIODevice::ReadOnly)) {
        result = readCapture(file);
    } else {
        result.error = file.errorString();
    }
    if (result.error.isEmpty()) {
        clearPackets();
        for (const PcapCapture::CapturedPacket& packet : result.packets) {
            statistics.add(packet.packet, packet.capturedLength);
        }
        const size_t count = result.packets.size();
        packetTableModel->appendPackets(std::move(result.packets));

        // Capture times and rates do not apply to a file.
        finishedElapsedMs = 0;
        statistics.startRate(0);
        updateElapsed();
        ui->statusLabel->setText(
            tr("Opened %1 packets from %2.").arg(count).arg(QFileInfo(fileName).fileName()));
    } else {
        ui->statusLabel->setText(tr("Unable to open PCAP."));
    }
    QApplication::restoreOverrideCursor();

    if (!result.error.isEmpty()) {
        QMessageBox::warning(this, tr("Open PCAP"), tr("Unable to open PCAP.") + '\n' + result.error);
    } else if (!result.warning.isEmpty()) {
        QMessageBox::warning(this, tr("Open PCAP"), result.warning);
    }
}

bool MainWindow::saveFile(const QString& title, const QString& defaultName, const QString& filter,
                          QIODevice::OpenMode textMode, const PacketWriter& writer,
                          const QString& savedMessage, const QString& failedMessage) {
    const QString fileName = QFileDialog::getSaveFileName(this, title, defaultName, filter);
    if (fileName.isEmpty()) {
        return false;
    }

    // QSaveFile replaces the target only after everything was written, so a failed
    // save never leaves a truncated file or destroys an existing one.
    QSaveFile file(fileName);
    if (file.open(QIODevice::WriteOnly | textMode) && writer(file) && file.commit()) {
        ui->statusLabel->setText(savedMessage);
        return true;
    }
    const QString message = failedMessage + '\n' + file.errorString();
    ui->statusLabel->setText(failedMessage);
    QMessageBox::warning(this, title, message);
    return false;
}

void MainWindow::saveLog() {
    if (packetRecords.empty()) {
        ui->statusLabel->setText(tr("No packets to save."));
        return;
    }
    saveFile(tr("Save Capture Log"), QStringLiteral("capture_log.txt"),
             tr("Text files (*.txt);;All files (*)"), QIODevice::Text,
             [this](QIODevice& file) {
                 return writeLog(file, packetRecords, packetTableModel->packetNumber(0));
             },
             tr("Capture log saved."), tr("Unable to save capture log."));
}

void MainWindow::savePcap() {
    if (packetRecords.empty()) {
        ui->statusLabel->setText(tr("No packets to save."));
        return;
    }
    if (!haveSameLinkType(packetRecords)) {
        QMessageBox::warning(
            this, tr("Save PCAP"),
            tr("The packets come from interfaces with different link types and cannot be "
               "saved in one PCAP file. Clear the list and capture from one interface."));
        return;
    }
    if (saveFile(tr("Save PCAP"), QStringLiteral("capture.pcap"),
                 tr("PCAP files (*.pcap);;All files (*)"), {},
                 [this](QIODevice& file) { return writePcap(file, packetRecords); },
                 tr("PCAP saved."), tr("Unable to save PCAP."))) {
        hasUnsavedCapture = false;
    }
}

void MainWindow::saveCsv() {
    if (packetRecords.empty()) {
        ui->statusLabel->setText(tr("No packets to save."));
        return;
    }
    saveFile(tr("Save CSV"), QStringLiteral("capture.csv"), tr("CSV files (*.csv);;All files (*)"),
             QIODevice::Text,
             [this](QIODevice& file) {
                 return writeCsv(file, packetRecords, packetTableModel->packetNumber(0));
             },
             tr("CSV saved."), tr("Unable to save CSV."));
}

void MainWindow::applyDisplayFilter() {
    packetProxyModel->setFilterText(ui->displayFilterLineEdit->text());
    ui->statusLabel->setText(tr("Display filter applied."));
}

void MainWindow::findNext() {
    const QString searchText = ui->searchLineEdit->text();
    if (searchText.isEmpty()) {
        ui->statusLabel->setText(tr("Enter text to search."));
        return;
    }

    const int rowCount = packetProxyModel->rowCount();
    const int columnCount = packetProxyModel->columnCount();
    if (rowCount == 0) {
        ui->statusLabel->setText(tr("No packets to search."));
        return;
    }

    QModelIndex current = ui->packetTableView->currentIndex();
    int startRow = current.isValid() ? current.row() : 0;
    int startColumn = current.isValid() ? current.column() + 1 : 0;
    if (startRow < 0) {
        startRow = 0;
        startColumn = 0;
    }

    for (int offset = 0; offset < rowCount * columnCount; ++offset) {
        const int absoluteIndex = startRow * columnCount + startColumn + offset;
        const int wrappedIndex = absoluteIndex % (rowCount * columnCount);
        const int row = wrappedIndex / columnCount;
        const int column = wrappedIndex % columnCount;
        const QModelIndex index = packetProxyModel->index(row, column);
        if (index.data(Qt::DisplayRole).toString().contains(searchText, Qt::CaseInsensitive)) {
            ui->packetTableView->setCurrentIndex(index);
            ui->packetTableView->selectRow(row);
            ui->statusLabel->setText(tr("Search result selected."));
            return;
        }
    }

    ui->statusLabel->setText(tr("Search text not found."));
}

qint64 MainWindow::elapsedMilliseconds() const {
    return activeWorker ? captureElapsed.elapsed() : finishedElapsedMs;
}

void MainWindow::updateElapsed() {
    ui->elapsedLabel->setText(tr("Elapsed: %1s").arg(elapsedMilliseconds() / 1000));
    updateStats();
}

void MainWindow::captureStats(int, int dropped, int interfaceDropped) {
    capturedPacketsDropped = dropped + interfaceDropped;
    updateStats();
}

void MainWindow::updateNumberColumnWidth() {
    // Resizing to the contents only considers some rows, which cuts off the numbers
    // further down a long list.
    QTableView* view = ui->packetTableView;
    const int digits = static_cast<int>(
        QString::number(packetTableModel->packetNumber(packetTableModel->rowCount())).size());
    const int margin = 2 * (view->style()->pixelMetric(QStyle::PM_FocusFrameHMargin, nullptr, view) + 4);
    const int bookmark = view->style()->pixelMetric(QStyle::PM_SmallIconSize, nullptr, view) + 4;
    const int number = view->fontMetrics().horizontalAdvance(QString(digits, QChar('0')));
    view->setColumnWidth(0, std::max(view->horizontalHeader()->sectionSizeHint(0),
                                     number + bookmark + margin));
}

void MainWindow::updateStats() {
    QStringList protocolLines;
    for (const auto& [protocol, count] : statistics.protocolCounts()) {
        protocolLines << QStringLiteral("%1:%2").arg(protocol).arg(count);
    }

    updateNumberColumnWidth();

    QString packets = QString::number(statistics.packets());
    if (static_cast<qint64>(packetRecords.size()) < statistics.packets()) {
        packets = tr("%1 (last %2 kept)").arg(packets).arg(packetRecords.size());
    }

    const qint64 elapsed = elapsedMilliseconds();
    ui->captureStatsLabel->setText(
        tr("Packets: %1 | Dropped: %2 | pps: %3 | B/s: %4 | %5")
            .arg(packets)
            .arg(capturedPacketsDropped)
            .arg(statistics.packetsPerSecond(elapsed))
            .arg(statistics.bytesPerSecond(elapsed))
            .arg(protocolLines.join(" ")));
}

void MainWindow::followStream() {
    const QModelIndex current = ui->packetTableView->currentIndex();
    if (!current.isValid()) {
        ui->statusLabel->setText(tr("Select a TCP packet first."));
        return;
    }

    const QModelIndex sourceIndex = packetProxyModel->mapToSource(current);
    const int packetIndex = sourceIndex.data(Qt::UserRole).toInt();
    if (packetIndex < 0 || packetIndex >= static_cast<int>(packetRecords.size())) {
        return;
    }

    ui->streamTextEdit->setPlainText(followStreamText(packetRecords, packetRecords[packetIndex].packet));
    ui->packetDetailTabWidget->setCurrentIndex(1);
}

void MainWindow::toggleBookmark() {
    const QModelIndex current = ui->packetTableView->currentIndex();
    if (!current.isValid()) return;
    const QModelIndex sourceIndex = packetProxyModel->mapToSource(current);
    const int packetIndex = sourceIndex.data(Qt::UserRole).toInt();
    const qint64 number = packetTableModel->packetNumber(packetIndex);
    if (!bookmarkedPackets.remove(number)) {
        bookmarkedPackets.insert(number);
    }
    packetTableModel->bookmarkChanged(packetIndex);
}

void MainWindow::showContextMenu(const QPoint& position) {
    const QModelIndex current = ui->packetTableView->indexAt(position);
    if (!current.isValid()) return;
    ui->packetTableView->setCurrentIndex(current);

    QMenu menu(this);
    QAction* copyAction = menu.addAction(tr("Copy Row"));
    QAction* sourceAction = menu.addAction(tr("Filter by Source"));
    QAction* destinationAction = menu.addAction(tr("Filter by Destination"));
    QAction* protocolAction = menu.addAction(tr("Filter by Protocol"));
    QAction* streamAction = menu.addAction(tr("Follow TCP Stream"));
    QAction* bookmarkAction = menu.addAction(tr("Toggle Bookmark"));

    connect(copyAction, &QAction::triggered, this, &MainWindow::copySelected);
    connect(sourceAction, &QAction::triggered, this, &MainWindow::filterBySelectedSource);
    connect(destinationAction, &QAction::triggered, this, &MainWindow::filterBySelectedDestination);
    connect(protocolAction, &QAction::triggered, this, &MainWindow::filterBySelectedProtocol);
    connect(streamAction, &QAction::triggered, this, &MainWindow::followStream);
    connect(bookmarkAction, &QAction::triggered, this, &MainWindow::toggleBookmark);

    menu.exec(ui->packetTableView->viewport()->mapToGlobal(position));
}

void MainWindow::copySelected() {
    const QModelIndex current = ui->packetTableView->currentIndex();
    if (!current.isValid()) return;
    QStringList fields;
    for (int column = 0; column < packetProxyModel->columnCount(); ++column) {
        fields << packetProxyModel->index(current.row(), column).data(Qt::DisplayRole).toString();
    }
    QApplication::clipboard()->setText(fields.join('\t'));
}

void MainWindow::filterBySelectedSource() {
    const QModelIndex current = ui->packetTableView->currentIndex();
    if (!current.isValid()) return;
    const QModelIndex source = packetProxyModel->mapToSource(current);
    const int packetIndex = source.data(Qt::UserRole).toInt();
    ui->displayFilterLineEdit->setText(
        QStringLiteral("src=%1").arg(sourceAddress(packetRecords[packetIndex].packet)));
    applyDisplayFilter();
}

void MainWindow::filterBySelectedDestination() {
    const QModelIndex current = ui->packetTableView->currentIndex();
    if (!current.isValid()) return;
    const QModelIndex source = packetProxyModel->mapToSource(current);
    const int packetIndex = source.data(Qt::UserRole).toInt();
    ui->displayFilterLineEdit->setText(
        QStringLiteral("dst=%1").arg(destinationAddress(packetRecords[packetIndex].packet)));
    applyDisplayFilter();
}

void MainWindow::filterBySelectedProtocol() {
    const QModelIndex current = ui->packetTableView->currentIndex();
    if (!current.isValid()) return;
    const QModelIndex source = packetProxyModel->mapToSource(current);
    const int packetIndex = source.data(Qt::UserRole).toInt();
    ui->displayFilterLineEdit->setText(protocolName(packetRecords[packetIndex].packet).toLower());
    applyDisplayFilter();
}

#include "mainwindow.moc"
