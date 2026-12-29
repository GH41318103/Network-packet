#pragma once

#include "CaptureStatistics.h"
#include "PcapCapture.h"

#include <QElapsedTimer>
#include <QIODevice>
#include <QMainWindow>
#include <QModelIndex>
#include <QPoint>
#include <QSet>
#include <QTranslator>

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
    using PacketWriter = bool (*)(QIODevice&, const std::vector<PcapCapture::CapturedPacket>&);
    bool saveFile(const QString& title, const QString& defaultName, const QString& filter,
                  QIODevice::OpenMode textMode, PacketWriter writer,
                  const QString& savedMessage, const QString& failedMessage);
    void openPcap();
    void saveLog();
    void savePcap();
    void saveCsv();
    void applyDisplayFilter();
    void findNext();
    void updateElapsed();
    void flushPackets();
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
    QSet<int> bookmarkedPackets;
    QTranslator translator;
    bool translatorInstalled = false;
    int packetsCapturedThisRun = 0;
    bool hasUnsavedCapture = false;
    int capturedPacketsDropped = 0;
};
