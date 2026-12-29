# Packet Capture Analyzer

Packet Capture Analyzer 是一款以 C++、Qt 6 和 CMake 開發的 Windows 桌面封包擷取與分析工具。

- **繁體中文文件：** [README.zh.md](README.zh.md)
- **English documentation:** [README.en.md](README.en.md)

## 功能一覽

- 使用 Npcap 擷取網路封包，支援介面選擇、協定篩選與自訂 BPF。
- 檢視 Ethernet、IPv4、IPv6、TCP、UDP、ARP 與基本 DNS/mDNS 資訊。
- 以搜尋和顯示篩選器整理封包，並查看 Detail、Hex 與基本 TCP Stream。
- 開啟 PCAP 與 PCAPNG 檔，並匯出 PCAP、CSV 與文字記錄。
- 從左下角 **Settings** 切換 English／繁體中文及深色／淺色主題。

## 下載

前往 [GitHub Releases](https://github.com/GH41318103/Network-packet/releases) 下載 Windows x64 發行包。解壓縮 ZIP 後，執行 `PacketCaptureQt.exe`；程式檔案、Qt DLL 與 plugins 必須維持在同一資料夾。

接著安裝 [Npcap](https://npcap.com/#download)，使用預設選項即可。程式會自動載入，不需要手動複製 `wpcap.dll` 或 `Packet.dll`。

## 系統需求

- Windows 10/11 64-bit
- Npcap runtime（需要即時擷取封包時）
- 擷取部分網路介面時可能需要以系統管理員身分執行

Npcap runtime 不包含在發行 ZIP 中，請從 [Npcap 官方網站](https://npcap.com/#download) 安裝。一般使用者不需要安裝 Qt 或 CMake。

## 從原始碼建置

建置環境與命令請參閱[繁體中文建置說明](README.zh.md#編譯)或[英文建置說明](README.en.md#build)。

## 介面操作手冊

查看[UI 介面功能介紹](ui介面功能介紹.md)，了解擷取設定、封包篩選、詳細資料檢視及匯出功能。

## 授權

本專案依 MIT License 授權，詳見 [LICENSE](LICENSE)。Npcap 為獨立軟體，依其自身授權條款提供。
