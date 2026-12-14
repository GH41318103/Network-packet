/********************************************************************************
** Form generated from reading UI file 'mainwindow.ui'
**
** Created by: Qt User Interface Compiler version 6.8.3
**
** WARNING! All changes made in this file will be lost when recompiling UI file!
********************************************************************************/

#ifndef UI_MAINWINDOW_H
#define UI_MAINWINDOW_H

#include <QtCore/QVariant>
#include <QtWidgets/QApplication>
#include <QtWidgets/QCheckBox>
#include <QtWidgets/QComboBox>
#include <QtWidgets/QGridLayout>
#include <QtWidgets/QGroupBox>
#include <QtWidgets/QHBoxLayout>
#include <QtWidgets/QHeaderView>
#include <QtWidgets/QLabel>
#include <QtWidgets/QLineEdit>
#include <QtWidgets/QMainWindow>
#include <QtWidgets/QProgressBar>
#include <QtWidgets/QPushButton>
#include <QtWidgets/QSpacerItem>
#include <QtWidgets/QSpinBox>
#include <QtWidgets/QSplitter>
#include <QtWidgets/QTabWidget>
#include <QtWidgets/QTableView>
#include <QtWidgets/QTextEdit>
#include <QtWidgets/QTreeWidget>
#include <QtWidgets/QVBoxLayout>
#include <QtWidgets/QWidget>

QT_BEGIN_NAMESPACE

class Ui_MainWindow
{
public:
    QWidget *centralwidget;
    QVBoxLayout *mainVerticalLayout;
    QGroupBox *captureSettingsGroupBox;
    QGridLayout *settingsGridLayout;
    QLabel *deviceLabel;
    QComboBox *deviceComboBox;
    QPushButton *refreshDevicesButton;
    QLabel *packetCountLabel;
    QSpinBox *captureCountSpinBox;
    QPushButton *startCaptureButton;
    QLabel *protocolFilterLabel;
    QComboBox *protocolFilterComboBox;
    QLabel *bpfFilterLabel;
    QLineEdit *bpfFilterLineEdit;
    QHBoxLayout *statusLayout;
    QLabel *statusLabel;
    QProgressBar *captureProgressBar;
    QLabel *elapsedLabel;
    QLabel *captureStatsLabel;
    QGroupBox *outputGroupBox;
    QVBoxLayout *outputVerticalLayout;
    QHBoxLayout *searchLayout;
    QLabel *searchLabel;
    QLineEdit *searchLineEdit;
    QLabel *displayFilterLabel;
    QLineEdit *displayFilterLineEdit;
    QPushButton *applyDisplayFilterButton;
    QPushButton *findNextButton;
    QCheckBox *autoScrollCheckBox;
    QSplitter *packetSplitter;
    QTableView *packetTableView;
    QTabWidget *packetDetailTabWidget;
    QWidget *detailTab;
    QVBoxLayout *detailTabLayout;
    QTreeWidget *detailTreeWidget;
    QWidget *streamTab;
    QVBoxLayout *streamTabLayout;
    QTextEdit *streamTextEdit;
    QWidget *hexTab;
    QVBoxLayout *hexTabLayout;
    QTextEdit *hexTextEdit;
    QHBoxLayout *outputButtonLayout;
    QSpacerItem *outputButtonSpacer;
    QPushButton *savePcapButton;
    QPushButton *saveCsvButton;
    QPushButton *followStreamButton;
    QPushButton *bookmarkButton;
    QPushButton *saveLogButton;
    QPushButton *clearOutputButton;

    void setupUi(QMainWindow *MainWindow)
    {
        if (MainWindow->objectName().isEmpty())
            MainWindow->setObjectName("MainWindow");
        MainWindow->resize(900, 620);
        centralwidget = new QWidget(MainWindow);
        centralwidget->setObjectName("centralwidget");
        mainVerticalLayout = new QVBoxLayout(centralwidget);
        mainVerticalLayout->setObjectName("mainVerticalLayout");
        captureSettingsGroupBox = new QGroupBox(centralwidget);
        captureSettingsGroupBox->setObjectName("captureSettingsGroupBox");
        settingsGridLayout = new QGridLayout(captureSettingsGroupBox);
        settingsGridLayout->setObjectName("settingsGridLayout");
        deviceLabel = new QLabel(captureSettingsGroupBox);
        deviceLabel->setObjectName("deviceLabel");

        settingsGridLayout->addWidget(deviceLabel, 0, 0, 1, 1);

        deviceComboBox = new QComboBox(captureSettingsGroupBox);
        deviceComboBox->setObjectName("deviceComboBox");

        settingsGridLayout->addWidget(deviceComboBox, 0, 1, 1, 1);

        refreshDevicesButton = new QPushButton(captureSettingsGroupBox);
        refreshDevicesButton->setObjectName("refreshDevicesButton");

        settingsGridLayout->addWidget(refreshDevicesButton, 0, 2, 1, 1);

        packetCountLabel = new QLabel(captureSettingsGroupBox);
        packetCountLabel->setObjectName("packetCountLabel");

        settingsGridLayout->addWidget(packetCountLabel, 1, 0, 1, 1);

        captureCountSpinBox = new QSpinBox(captureSettingsGroupBox);
        captureCountSpinBox->setObjectName("captureCountSpinBox");
        captureCountSpinBox->setMinimum(1);
        captureCountSpinBox->setMaximum(1000);
        captureCountSpinBox->setValue(10);

        settingsGridLayout->addWidget(captureCountSpinBox, 1, 1, 1, 1);

        startCaptureButton = new QPushButton(captureSettingsGroupBox);
        startCaptureButton->setObjectName("startCaptureButton");

        settingsGridLayout->addWidget(startCaptureButton, 1, 2, 1, 1);

        protocolFilterLabel = new QLabel(captureSettingsGroupBox);
        protocolFilterLabel->setObjectName("protocolFilterLabel");

        settingsGridLayout->addWidget(protocolFilterLabel, 2, 0, 1, 1);

        protocolFilterComboBox = new QComboBox(captureSettingsGroupBox);
        protocolFilterComboBox->addItem(QString());
        protocolFilterComboBox->addItem(QString());
        protocolFilterComboBox->addItem(QString());
        protocolFilterComboBox->addItem(QString());
        protocolFilterComboBox->addItem(QString());
        protocolFilterComboBox->addItem(QString());
        protocolFilterComboBox->addItem(QString());
        protocolFilterComboBox->addItem(QString());
        protocolFilterComboBox->setObjectName("protocolFilterComboBox");

        settingsGridLayout->addWidget(protocolFilterComboBox, 2, 1, 1, 1);

        bpfFilterLabel = new QLabel(captureSettingsGroupBox);
        bpfFilterLabel->setObjectName("bpfFilterLabel");

        settingsGridLayout->addWidget(bpfFilterLabel, 3, 0, 1, 1);

        bpfFilterLineEdit = new QLineEdit(captureSettingsGroupBox);
        bpfFilterLineEdit->setObjectName("bpfFilterLineEdit");

        settingsGridLayout->addWidget(bpfFilterLineEdit, 3, 1, 1, 1);


        mainVerticalLayout->addWidget(captureSettingsGroupBox);

        statusLayout = new QHBoxLayout();
        statusLayout->setObjectName("statusLayout");
        statusLabel = new QLabel(centralwidget);
        statusLabel->setObjectName("statusLabel");

        statusLayout->addWidget(statusLabel);

        captureProgressBar = new QProgressBar(centralwidget);
        captureProgressBar->setObjectName("captureProgressBar");
        captureProgressBar->setMinimum(0);
        captureProgressBar->setMaximum(100);
        captureProgressBar->setValue(0);

        statusLayout->addWidget(captureProgressBar);

        elapsedLabel = new QLabel(centralwidget);
        elapsedLabel->setObjectName("elapsedLabel");

        statusLayout->addWidget(elapsedLabel);

        captureStatsLabel = new QLabel(centralwidget);
        captureStatsLabel->setObjectName("captureStatsLabel");

        statusLayout->addWidget(captureStatsLabel);


        mainVerticalLayout->addLayout(statusLayout);

        outputGroupBox = new QGroupBox(centralwidget);
        outputGroupBox->setObjectName("outputGroupBox");
        outputVerticalLayout = new QVBoxLayout(outputGroupBox);
        outputVerticalLayout->setObjectName("outputVerticalLayout");
        searchLayout = new QHBoxLayout();
        searchLayout->setObjectName("searchLayout");
        searchLabel = new QLabel(outputGroupBox);
        searchLabel->setObjectName("searchLabel");

        searchLayout->addWidget(searchLabel);

        searchLineEdit = new QLineEdit(outputGroupBox);
        searchLineEdit->setObjectName("searchLineEdit");

        searchLayout->addWidget(searchLineEdit);

        displayFilterLabel = new QLabel(outputGroupBox);
        displayFilterLabel->setObjectName("displayFilterLabel");

        searchLayout->addWidget(displayFilterLabel);

        displayFilterLineEdit = new QLineEdit(outputGroupBox);
        displayFilterLineEdit->setObjectName("displayFilterLineEdit");

        searchLayout->addWidget(displayFilterLineEdit);

        applyDisplayFilterButton = new QPushButton(outputGroupBox);
        applyDisplayFilterButton->setObjectName("applyDisplayFilterButton");

        searchLayout->addWidget(applyDisplayFilterButton);

        findNextButton = new QPushButton(outputGroupBox);
        findNextButton->setObjectName("findNextButton");

        searchLayout->addWidget(findNextButton);

        autoScrollCheckBox = new QCheckBox(outputGroupBox);
        autoScrollCheckBox->setObjectName("autoScrollCheckBox");
        autoScrollCheckBox->setChecked(true);

        searchLayout->addWidget(autoScrollCheckBox);


        outputVerticalLayout->addLayout(searchLayout);

        packetSplitter = new QSplitter(outputGroupBox);
        packetSplitter->setObjectName("packetSplitter");
        packetSplitter->setOrientation(Qt::Horizontal);
        packetTableView = new QTableView(packetSplitter);
        packetTableView->setObjectName("packetTableView");
        packetTableView->setAlternatingRowColors(true);
        packetSplitter->addWidget(packetTableView);
        packetDetailTabWidget = new QTabWidget(packetSplitter);
        packetDetailTabWidget->setObjectName("packetDetailTabWidget");
        detailTab = new QWidget();
        detailTab->setObjectName("detailTab");
        detailTabLayout = new QVBoxLayout(detailTab);
        detailTabLayout->setObjectName("detailTabLayout");
        detailTreeWidget = new QTreeWidget(detailTab);
        detailTreeWidget->setObjectName("detailTreeWidget");
        detailTreeWidget->setColumnCount(2);

        detailTabLayout->addWidget(detailTreeWidget);

        packetDetailTabWidget->addTab(detailTab, QString());
        streamTab = new QWidget();
        streamTab->setObjectName("streamTab");
        streamTabLayout = new QVBoxLayout(streamTab);
        streamTabLayout->setObjectName("streamTabLayout");
        streamTextEdit = new QTextEdit(streamTab);
        streamTextEdit->setObjectName("streamTextEdit");
        streamTextEdit->setReadOnly(true);
        streamTextEdit->setLineWrapMode(QTextEdit::NoWrap);

        streamTabLayout->addWidget(streamTextEdit);

        packetDetailTabWidget->addTab(streamTab, QString());
        hexTab = new QWidget();
        hexTab->setObjectName("hexTab");
        hexTabLayout = new QVBoxLayout(hexTab);
        hexTabLayout->setObjectName("hexTabLayout");
        hexTextEdit = new QTextEdit(hexTab);
        hexTextEdit->setObjectName("hexTextEdit");
        hexTextEdit->setReadOnly(true);
        hexTextEdit->setLineWrapMode(QTextEdit::NoWrap);

        hexTabLayout->addWidget(hexTextEdit);

        packetDetailTabWidget->addTab(hexTab, QString());
        packetSplitter->addWidget(packetDetailTabWidget);

        outputVerticalLayout->addWidget(packetSplitter);

        outputButtonLayout = new QHBoxLayout();
        outputButtonLayout->setObjectName("outputButtonLayout");
        outputButtonSpacer = new QSpacerItem(40, 20, QSizePolicy::Policy::Expanding, QSizePolicy::Policy::Minimum);

        outputButtonLayout->addItem(outputButtonSpacer);

        savePcapButton = new QPushButton(outputGroupBox);
        savePcapButton->setObjectName("savePcapButton");

        outputButtonLayout->addWidget(savePcapButton);

        saveCsvButton = new QPushButton(outputGroupBox);
        saveCsvButton->setObjectName("saveCsvButton");

        outputButtonLayout->addWidget(saveCsvButton);

        followStreamButton = new QPushButton(outputGroupBox);
        followStreamButton->setObjectName("followStreamButton");

        outputButtonLayout->addWidget(followStreamButton);

        bookmarkButton = new QPushButton(outputGroupBox);
        bookmarkButton->setObjectName("bookmarkButton");

        outputButtonLayout->addWidget(bookmarkButton);

        saveLogButton = new QPushButton(outputGroupBox);
        saveLogButton->setObjectName("saveLogButton");

        outputButtonLayout->addWidget(saveLogButton);

        clearOutputButton = new QPushButton(outputGroupBox);
        clearOutputButton->setObjectName("clearOutputButton");

        outputButtonLayout->addWidget(clearOutputButton);


        outputVerticalLayout->addLayout(outputButtonLayout);


        mainVerticalLayout->addWidget(outputGroupBox);

        MainWindow->setCentralWidget(centralwidget);

        retranslateUi(MainWindow);

        QMetaObject::connectSlotsByName(MainWindow);
    } // setupUi

    void retranslateUi(QMainWindow *MainWindow)
    {
        MainWindow->setWindowTitle(QCoreApplication::translate("MainWindow", "Packet Capture Analyzer", nullptr));
        captureSettingsGroupBox->setTitle(QCoreApplication::translate("MainWindow", "Capture Settings", nullptr));
        deviceLabel->setText(QCoreApplication::translate("MainWindow", "Network device:", nullptr));
        refreshDevicesButton->setText(QCoreApplication::translate("MainWindow", "Refresh Devices", nullptr));
        packetCountLabel->setText(QCoreApplication::translate("MainWindow", "Packet count:", nullptr));
        startCaptureButton->setText(QCoreApplication::translate("MainWindow", "Start Capture", nullptr));
        protocolFilterLabel->setText(QCoreApplication::translate("MainWindow", "Protocol filter:", nullptr));
        protocolFilterComboBox->setItemText(0, QCoreApplication::translate("MainWindow", "All", nullptr));
        protocolFilterComboBox->setItemText(1, QCoreApplication::translate("MainWindow", "TCP", nullptr));
        protocolFilterComboBox->setItemText(2, QCoreApplication::translate("MainWindow", "UDP", nullptr));
        protocolFilterComboBox->setItemText(3, QCoreApplication::translate("MainWindow", "IPv4", nullptr));
        protocolFilterComboBox->setItemText(4, QCoreApplication::translate("MainWindow", "IPv6", nullptr));
        protocolFilterComboBox->setItemText(5, QCoreApplication::translate("MainWindow", "ARP", nullptr));
        protocolFilterComboBox->setItemText(6, QCoreApplication::translate("MainWindow", "ICMP", nullptr));
        protocolFilterComboBox->setItemText(7, QCoreApplication::translate("MainWindow", "ICMPv6", nullptr));

        bpfFilterLabel->setText(QCoreApplication::translate("MainWindow", "Custom BPF:", nullptr));
        bpfFilterLineEdit->setPlaceholderText(QCoreApplication::translate("MainWindow", "tcp or udp port 5353", nullptr));
        statusLabel->setText(QCoreApplication::translate("MainWindow", "Ready.", nullptr));
        elapsedLabel->setText(QCoreApplication::translate("MainWindow", "Elapsed: 0s", nullptr));
        captureStatsLabel->setText(QCoreApplication::translate("MainWindow", "Packets: 0 | Dropped: 0 | pps: 0 | B/s: 0", nullptr));
        outputGroupBox->setTitle(QCoreApplication::translate("MainWindow", "Captured Packets", nullptr));
        searchLabel->setText(QCoreApplication::translate("MainWindow", "Search:", nullptr));
        displayFilterLabel->setText(QCoreApplication::translate("MainWindow", "Display filter:", nullptr));
        displayFilterLineEdit->setPlaceholderText(QCoreApplication::translate("MainWindow", "tcp, udp, dns, port 5353, host 192.168.1.1", nullptr));
        applyDisplayFilterButton->setText(QCoreApplication::translate("MainWindow", "Apply", nullptr));
        findNextButton->setText(QCoreApplication::translate("MainWindow", "Find Next", nullptr));
        autoScrollCheckBox->setText(QCoreApplication::translate("MainWindow", "Auto-scroll", nullptr));
        QTreeWidgetItem *___qtreewidgetitem = detailTreeWidget->headerItem();
        ___qtreewidgetitem->setText(1, QCoreApplication::translate("MainWindow", "Value", nullptr));
        ___qtreewidgetitem->setText(0, QCoreApplication::translate("MainWindow", "Field", nullptr));
        packetDetailTabWidget->setTabText(packetDetailTabWidget->indexOf(detailTab), QCoreApplication::translate("MainWindow", "Detail", nullptr));
        packetDetailTabWidget->setTabText(packetDetailTabWidget->indexOf(streamTab), QCoreApplication::translate("MainWindow", "Stream", nullptr));
        packetDetailTabWidget->setTabText(packetDetailTabWidget->indexOf(hexTab), QCoreApplication::translate("MainWindow", "Hex", nullptr));
        savePcapButton->setText(QCoreApplication::translate("MainWindow", "Save PCAP", nullptr));
        saveCsvButton->setText(QCoreApplication::translate("MainWindow", "Save CSV", nullptr));
        followStreamButton->setText(QCoreApplication::translate("MainWindow", "Follow Stream", nullptr));
        bookmarkButton->setText(QCoreApplication::translate("MainWindow", "Bookmark", nullptr));
        saveLogButton->setText(QCoreApplication::translate("MainWindow", "Save Log", nullptr));
        clearOutputButton->setText(QCoreApplication::translate("MainWindow", "Clear Output", nullptr));
    } // retranslateUi

};

namespace Ui {
    class MainWindow: public Ui_MainWindow {};
} // namespace Ui

QT_END_NAMESPACE

#endif // UI_MAINWINDOW_H
