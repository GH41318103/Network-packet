#pragma once

#include "CaptureStatistics.h"
#include "PacketRetention.h"
#include "PcapCapture.h"

#include <QElapsedTimer>
#include <QIODevice>
#include <QMainWindow>
#include <QModelIndex>
#include <QPoint>
#include <QSet>
#include <QTranslator>

#include <functional>
#include <vector>

namespace Ui {
class MainWindow;
}

class CaptureWorker;
class PacketTableModel;
class PacketSortProxyModel;
class QTimer;

class MainWindow : public QMainWindow {
    Q_OBJECT

public:
    explicit MainWindow(QWidget* parent = nullptr);
    ~MainWindow() override;

private:
    void refreshDevices();
    void toggleCapture();
    void openSettings();
    void applyTheme(const QString& theme);
    using PacketWriter = std::function<bool(QIODevice&)>;
    bool saveFile(const QString& title, const QString& defaultName, const QString& filter,
                  QIODevice::OpenMode textMode, const PacketWriter& writer,
                  const QString& savedMessage, const QString& failedMessage);
    void openPcap();
    void saveLog();
    void savePcap();
    void saveCsv();
    void applyDisplayFilter();
    void findNext();
    void updateElapsed();
    void flushPackets();
    void discardOldPackets();
    void clearPackets();
    void captureFinished();
    qint64 elapsedMilliseconds() const;
    void showPacketDetails(const QModelIndex& current, const QModelIndex& previous);
    void highlightHexRange();
    void followStream();
    void toggleBookmark();
    void showContextMenu(const QPoint& position);
    void copySelected();
    void filterBySelectedSource();
    void filterBySelectedDestination();
    void filterBySelectedProtocol();
    void updateStats();
    void updateNumberColumnWidth();
    void captureStats(int received, int dropped, int interfaceDropped);
    void changeEvent(QEvent* event) override;

    Ui::MainWindow* ui;
    CaptureWorker* activeWorker = nullptr;
    QTimer* elapsedTimer = nullptr;
    QTimer* flushTimer = nullptr;
    QElapsedTimer captureElapsed;
    qint64 finishedElapsedMs = 0;
    CaptureStatistics statistics;
    std::vector<PcapCapture::CapturedPacket> packetRecords;
    PacketTableModel* packetTableModel = nullptr;
    PacketSortProxyModel* packetProxyModel = nullptr;
    QSet<qint64> bookmarkedPackets; // Packet numbers
    QTranslator translator;
    bool translatorInstalled = false;
    RetentionLimits retentionLimits;
    qint64 packetsCapturedThisRun = 0;
    bool hasUnsavedCapture = false;
    int capturedPacketsDropped = 0;
};
