# Packet Capture Analyzer UI 介面功能介紹

本文說明 `Packet Capture Analyzer` 主視窗中的各項功能與操作方式。

## 1. Capture Settings（擷取設定）

視窗上方的 `Capture Settings` 區域負責設定封包擷取來源與條件。

### Network device（網路介面）

- 顯示目前可用的網路介面。
- 每個項目會顯示介面描述及其 Npcap 裝置名稱。
- 若沒有顯示介面，請確認已安裝 Npcap runtime，並以 Administrator 身分執行程式。

### Refresh Devices（重新整理介面）

- 重新搜尋可用的網路介面。
- 擷取進行中時，此按鈕會暫時停用。

### Packet count（擷取封包數量）

- 設定本次擷取的封包數量。
- 可設定 1 到 1,000,000；設為 0 會顯示 `Unlimited`，持續擷取到按下停止。
- 列表最多保留 100,000 個封包或 512 MB，超過時捨棄最舊的封包；數量可在 `Settings` 的 `Packets to keep` 調整。
- 被捨棄的封包無法匯出；其餘封包的編號不變。
- 擷取中此設定會暫時停用。

### Protocol filter（協定擷取過濾器）

可選擇：

- `All`
- `TCP`
- `UDP`
- `IPv4`
- `IPv6`
- `ARP`
- `ICMP`
- `ICMPv6`

Protocol filter 會轉成基本的 BPF 擷取條件。若 `Custom BPF` 有內容，Custom BPF 會優先使用。

### Custom BPF（自訂擷取過濾器）

- 可輸入 Npcap/WinPcap 相容的 BPF 表達式。
- 常見範例：

```text
tcp
udp port 5353
tcp port 443
host 192.168.1.10
icmp or arp
```

- 自訂 BPF 會覆蓋 Protocol filter。

### Start Capture / Stop Capture（開始／停止擷取）

- 首次點選 `Start Capture`：開始擷取。
- 擷取中按鈕會變成 `Stop Capture`：點選後要求停止擷取。
- 擷取完成或停止後，按鈕會恢復為 `Start Capture`。

## 2. 擷取狀態列

`Capture Settings` 下方會顯示目前擷取狀態。

### Status（狀態）

顯示目前操作結果，例如：

- `Ready`
- `Capturing packets...`
- `Capture finished.`
- `Capture stopped.`
- `No network devices found.`
- 錯誤或 Npcap 載入訊息

### Progress（進度）

- 顯示已擷取封包數量與設定的 Packet count。
- 擷取完成後會填滿進度條。

### Elapsed（經過時間）

- 顯示本次擷取已經過的秒數。

### Capture statistics（擷取統計）

顯示：

- `Packets`：目前擷取到的封包數量
- `Dropped`：丟棄封包數量
- `pps`：每秒封包數
- `B/s`：每秒位元組數
- 協定統計，例如 `TCP:20 UDP:5`

## 3. Captured Packets（擷取封包）

主要區域會以表格顯示擷取到的封包。

### 封包列表欄位

| 欄位 | 說明 |
| --- | --- |
| No. | 封包編號 |
| Time | 封包擷取的日期與時間（本機時區） |
| Source | 來源 IP 或 MAC 位址 |
| Destination | 目的 IP 或 MAC 位址 |
| Protocol | 判定出的主要協定 |
| Length | 擷取到的封包長度 |
| Info | 封包重點：埠號與 TCP 旗標、DNS 查詢與結果、ARP、ICMP 等；滑鼠停留可看完整摘要 |

封包列表支援：

- 點選欄位標題進行排序
- 選取整列封包
- 使用不同顏色區分 TCP、UDP、ARP、IPv6 等協定
- 在第一欄顯示書籋牌記

## 4. Search（搜尋）

`Search` 文字框可在目前封包列表中搜尋文字。

操作方式：

1. 在 `Search` 輸入文字。
2. 按 `Enter` 或點選 `Find Next`。
3. 程式會由目前位置開始尋找，並選取符合的封包。
4. 找不到結果時會顯示 `Search text not found.`。

搜尋會檢查封包表格中的所有欄位，不區分大小寫。

## 5. Display filter（顯示過濾器）

Display filter 只會篩選目前表格，不會改變實際擷取到的封包。

操作方式：

1. 在 `Display filter` 輸入條件。
2. 按 `Enter` 或點選 `Apply`。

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

以逗號分隔的條件會視為 OR，例如：

```text
tcp, udp, dns
```

若 Display filter 為空，會顯示所有封包。

## 6. Auto-scroll（自動捲動）

- 預設啟用。
- 擷取封包時，表格會自動捲動到最新封包。
- 若要檢視較早的封包，可取消勾選。

## 7. Detail（封包詳細資料）

選取封包列表中的一列後，右側 `Detail` 分頁會顯示封包欄位。

可查看：

- Frame：擷取長度與原始長度
- Ethernet：來源／目的 MAC、EtherType
- IPv4：來源／目的 IP、TTL、Protocol
- IPv6：來源／目的 IPv6、Next Header
- ARP：操作、來源／目的 IP 與 MAC
- TCP：連接埠、序號、確認號、旗標
- UDP：來源／目的連接埠、長度
- DNS/mDNS：Questions 與 Resource Records

點選 Detail 中的欄位時，Hex 分頁會對應高亮相關位元組。

## 8. Hex（十六進位資料）

`Hex` 分頁顯示封包原始資料：

- Offset：位元組偏移位置
- Hex：每 16 個位元組的十六進位內容
- ASCII：可列印 ASCII 字元預覽

選取 Detail 欄位後，相關 Hex 範圍會自動高亮。

## 9. Stream（TCP Stream）

`Stream` 分頁顯示選取 TCP 封包的基本 payload 重組結果。

- 只支援基本 TCP payload 排序。
- 不完整處理重傳、亂序與封包遺失。
- 需要先選取 TCP 封包，再點選 `Follow Stream`。

## 10. 底部功能按鈕

### Settings

- 開啟設定對話框，切換介面語言：English 或繁體中文。
- 切換主題顏色：深色或淺色。
- 按下 `OK` 後立即套用，並保存設定供下次啟動使用；按下 `Cancel` 則不套用。
- 擷取進行中無法開啟設定。

### Open PCAP

- 開啟既有的 `.pcap` 或 `.pcapng` 檔，取代目前的封包列表；擷取中無法使用。
- 若擷取到的封包尚未存成 PCAP，會先詢問是否捨棄。
- 儲存時一律使用 PCAP；若檔案內含不同連結類型的介面，則無法存成單一 PCAP。
- 最多載入 200,000 個封包或 512 MB，超過時會提示。

### Save PCAP

- 將目前擷取到的封包匯出為 classic PCAP。
- 使用 microsecond timestamp。
- 適合使用 Wireshark 等工具開啟。

### Save CSV

- 將封包表格匯出為 CSV。
- 包含編號、時間、來源、目的、協定、長度與摘要。

### Follow Stream

- 依實際對話順序重組目前選取的 TCP 連線；`A` 是所選封包的來源端。
- 重傳內容只顯示一次，缺漏處會標示缺少的位元組數。
- 若未選取封包，會提示先選取 TCP 封包。

### Bookmark

- 將目前選取的封包加入或移除書籤。
- 書籤會在封包列表第一欄顯示。

### Save Log

- 將目前擷取到的封包摘要匯出為文字檔。
- 適合快速記錄及文字檢視。

### Clear Output

- 清除目前封包列表。
- 同時清除 Detail、Hex、Stream 與統計資訊。

## 11. 右鍵選單

在封包列表上按右鍵，可使用：

- `Copy Row`：複製整列資料
- `Filter by Source`：以來源位址建立 Display filter
- `Filter by Destination`：以目的位址建立 Display filter
- `Filter by Protocol`：以目前協定建立 Display filter
- `Follow TCP Stream`：重組目前 TCP 封包的 stream
- `Toggle Bookmark`：加入或移除書籋牌記

## 12. 一般操作流程

1. 選擇 `Network device`。
2. 設定 `Packet count`。
3. 選擇 `Protocol filter`，或輸入 `Custom BPF`。
4. 點選 `Start Capture`。
5. 擷取中可點選 `Stop Capture` 提前停止。
6. 從封包列表選取封包，查看 `Detail`、`Hex` 或 `Stream`。
7. 使用 `Display filter` 或 `Search` 找到目標封包。
8. 使用 `Save PCAP`、`Save CSV` 或 `Save Log` 匯出結果。
9. 點選左下角 `Settings` 切換介面語言或主題。

## 13. 介面畫面

![封包擷取介面](https://github.com/user-attachments/assets/41aa78f0-5321-44f5-be37-1dea3e42430d)

![封包分析介面](https://github.com/user-attachments/assets/8255763e-bed1-44e3-9dfa-7af0e79dc137)
