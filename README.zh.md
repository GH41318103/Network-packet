# Packet Capture Analyzer

Packet Capture Analyzer 是一套 Windows Qt 6 桌面封包分析工具，支援即時擷取、
通訊協定檢視、過濾、Stream 查看與封包匯出。

程式使用現有的 Npcap/WinPcap 相容後端與 Qt Widgets UI，支援 Ethernet、
IPv4、IPv6、TCP、UDP、ARP 解析，以及基本 DNS/mDNS 解碼。

## 功能

- 從指定網路介面進行即時擷取
- 指定封包數量，或使用 Start/Stop 控制擷取
- Protocol capture filter：All、TCP、UDP、IPv4、IPv6、ARP、ICMP、ICMPv6
- 自訂 BPF capture filter
- 擷取後使用 Display filter 篩選封包
- 可排序封包表格：No、Time、Source、Destination、Protocol、Length、Info
- Protocol 顏色規則與封包書籤
- Ethernet、IPv4、IPv6、TCP、UDP、ARP、DNS/mDNS Detail 樹
- Hex 檢視：Offset、16-byte Hex、ASCII 預覽，以及 Detail 欄位高亮
- 基本 TCP Stream 重組
- Packet/秒、Bytes/秒、Protocol 統計與 dropped packet 統計
- 開啟 PCAP 與 PCAPNG 檔（不需安裝 Npcap）
- 匯出文字、CSV 或 PCAP
- 搜尋、Auto-scroll、右鍵 Copy/Filter/Follow
- Settings：切換繁體中文／英文介面與淺色／深色主題

## 系統需求

- Windows 10/11 64-bit
- Qt 6.8.3 MinGW 64-bit
- Qt 相容的 MinGW 13.1 toolchain
- CMake 3.16 或更新
- Npcap SDK 1.17
- 目標電腦需安裝 Npcap runtime
- 即時擷取可能需要 Administrator 權限

本專案預期的 Qt SDK 與 toolchain 路徑：

```text
C:\Qt\6.8.3\mingw_64
C:\Qt\Tools\mingw1310_64
```

Npcap SDK headers 位於專案內：

```text
Npcap-SDK\Include
```

## 編譯

在專案根目錄執行：

```powershell
$env:PATH = "C:\Qt\6.8.3\mingw_64\bin;C:\Qt\Tools\mingw1310_64\bin;$env:PATH"

cmake -S . -B build -G "MinGW Makefiles" `
  -DCMAKE_BUILD_TYPE=Release `
  -DCMAKE_PREFIX_PATH="C:/Qt/6.8.3/mingw_64" `
  -DCMAKE_CXX_COMPILER="C:/Qt/Tools/mingw1310_64/bin/g++.exe" `
  -DCMAKE_MAKE_PROGRAM="C:/Qt/Tools/mingw1310_64/bin/mingw32-make.exe"
```

建置：

```powershell
cmake --build build --config Release --parallel
```

執行檔位置：

```text
build\PacketCaptureQt.exe
```

執行單元測試：

```powershell
ctest --test-dir build --output-on-failure
```

若不需要測試，可在設定時加上 `-DBUILD_TESTING=OFF`。

## 部署 Qt Runtime

Release 建置後執行 `windeployqt`：

```powershell
C:\Qt\6.8.3\mingw_64\bin\windeployqt.exe `
  --release --compiler-runtime build\PacketCaptureQt.exe
```

執行檔與 Qt DLL、plugins 必須放在同一個目錄。

## 執行

```powershell
.\build\PacketCaptureQt.exe
```

如果沒有顯示網路介面：

1. 安裝 Npcap 或相容的 WinPcap runtime。
2. 使用 Administrator 執行。
3. 使用 Npcap 預設選項安裝即可，不需要手動複製 `Packet.dll` 或 `wpcap.dll`。

## 使用方式

1. 選擇網路介面。
2. 設定封包數量；設為 0 表示不限數量。
3. 選擇 Protocol filter，或輸入自訂 BPF。
4. 點選 **Start Capture**。
5. 擷取中點選 **Stop Capture** 停止。
6. 選取封包後查看 Detail 與 Hex。
7. 選取 TCP 封包後使用 **Follow Stream**。
8. 使用 **Save PCAP**、**Save CSV** 或 **Save Log** 匯出。
9. 點選左下角 **Settings** 切換介面語言與主題顏色。

### Capture Filter

Protocol filter 會轉成基本 BPF：

```text
TCP     -> tcp
UDP     -> udp
IPv4    -> ip
IPv6    -> ip6
ARP     -> arp
ICMP    -> icmp
ICMPv6  -> icmp6
```

自訂 BPF 優先於 Protocol filter。範例：

```text
udp port 5353
tcp port 443
host 192.168.1.10
icmp or arp
```

### Display Filter

Display filter只篩選目前表格，不會改變實際擷取。

支援的條件包括：

```text
tcp
udp
arp
ipv4
ipv6
icmp
dns
mdns
port 5353
host 192.168.1.10
src 192.168.1.10
dst 224.0.0.251
contains MacBook
```

逗號分隔的條件會視為 OR：

```text
tcp, udp, dns
```

## 專案結構

```text
.
|-- CMakeLists.txt
|-- README.md
|-- README.en.md
|-- README.zh.md
|-- ui介面功能介紹.md
|-- UI/
|   |-- main.cpp
|   |-- mainwindow.cpp
|   |-- mainwindow.h
|   `-- mainwindow.ui
|-- core/
|   |-- CaptureExport.cpp / .h
|   |-- CaptureImport.cpp / .h
|   |-- CaptureStatistics.h
|   |-- PacketAnalysis.cpp / .h
|   |-- PacketInfo.cpp / .h
|   |-- PacketRetention.h
|   `-- TcpStream.cpp / .h
|-- tests/
|   |-- CMakeLists.txt
|   `-- tst_packetanalysis.cpp
|-- include/
|   |-- PcapCapture.h
|   |-- PacketParser.h
|   |-- Packet.h
|   `-- ... protocol header files
|-- Npcap-SDK/
|   `-- Include/
`-- translations/
    `-- PacketCaptureAnalyzer_zh_TW.ts
```

## 主要元件

- `UI/mainwindow.ui`: Qt Designer UI 版面
- `UI/mainwindow.cpp`: UI 邏輯、model/view、Detail tree 與 Hex
- `UI/mainwindow.h`: MainWindow 宣告
- `core/PacketAnalysis.cpp`: 不依賴 UI 的格式化、display filter、DNS 解碼與 TCP payload 擷取
- `core/CaptureExport.cpp`: PCAP、CSV 與文字記錄的寫入
- `core/CaptureImport.cpp`: PCAP 與 PCAPNG 檔讀取
- `core/PacketInfo.cpp`: Info 欄的單行說明
- `core/PacketRetention.h`: 決定捨棄多少舊封包
- `core/TcpStream.cpp`: TCP 對話重組
- `core/CaptureStatistics.h`: 逐封包累加的統計與速率
- `include/PcapCapture.h`: 裝置列舉、擷取、BPF、callback、停止與統計
- `include/PacketParser.h`: Ethernet、IPv4、IPv6、TCP、UDP、ARP 解析
- `include/Packet.h`: 封包容器與 summary

## 已知限制

- DNS/mDNS 解碼目前針對常見 Questions 與 Resource Records。
- Display filter 語法比 Wireshark display filter 簡單。
- Follow Stream 會依對話順序重組、去除重傳並標示缺漏；若擷取從連線中途開始，早於第一個擷取片段的亂序資料會被略過。
- IP 分片不會重組；第二個以後的分片只顯示為 IPv4。
- PCAP 匯出使用 classic PCAP 格式與 microsecond timestamp。
- 可開啟 PCAP 與 PCAPNG，但只能匯出 PCAP；PCAPNG 的註解與名稱解析資訊不會顯示，也不支援壓縮檔。
- 擷取時預設只保留最後 100,000 個封包，且最多 512 MB；數量可在 Settings 調整，較舊的封包會被捨棄。
- 單一檔案最多載入 200,000 個封包或 512 MB。
- Capture statistics 依賴目前安裝的 Npcap/WinPcap runtime。

## 常見問題

### CMake 找不到 Qt6

設定 `CMAKE_PREFIX_PATH`：

```text
C:/Qt/6.8.3/mingw_64
```

### CMake 找不到 `pcap.h`

確認 `Npcap-SDK/Include/pcap.h` 存在，或設定：

```text
-DNPCAP_SDK_INCLUDE_DIR=C:/Npcap-SDK/Include
```

### 執行時出現缺少 DLL

執行 `windeployqt`，並讓 Qt DLL/plugins 與 `PacketCaptureQt.exe` 在同一目錄。

### 沒有列出網路介面

- 安裝 Npcap runtime。
- 使用 Administrator 執行。
- 確認 `C:\Windows\System32\Npcap` 內有 `Packet.dll` 與 `wpcap.dll`；若沒有，請重新安裝 Npcap。

### CMake Tools 沒有顯示 GCC 13.1

可直接在 `.vscode/settings.json` 指定 compiler：

```json
"cmake.configureSettings": {
  "CMAKE_PREFIX_PATH": "C:/Qt/6.8.3/mingw_64",
  "CMAKE_CXX_COMPILER": "C:/Qt/Tools/mingw1310_64/bin/g++.exe",
  "CMAKE_MAKE_PROGRAM": "C:/Qt/Tools/mingw1310_64/bin/mingw32-make.exe"
}
```
