#pragma once

#include "PcapCapture.h"

#include <QElapsedTimer>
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
    void saveLog();
    void savePcap();
    void saveCsv();
    void applyDisplayFilter();
    void findNext();
    void updateElapsed();
    void addPacket(const PcapCapture::CapturedPacket& packet);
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
    void appendCaptureOutput(const QString& text);
    void changeEvent(QEvent* event) override;

    Ui::MainWindow* ui;
    CaptureWorker* activeWorker = nullptr;
    QTimer* elapsedTimer = nullptr;
    QElapsedTimer captureElapsed;
    std::vector<PcapCapture::CapturedPacket> packetRecords;
    PacketTableModel* packetTableModel = nullptr;
    PacketSortProxyModel* packetProxyModel = nullptr;
    QSet<int> bookmarkedPackets;
    QTranslator translator;
    bool translatorInstalled = false;
    int packetsCapturedThisRun = 0;
    int capturedPacketsReceived = 0;
    int capturedPacketsDropped = 0;
};
