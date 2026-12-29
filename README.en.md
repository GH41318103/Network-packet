# Packet Capture Analyzer

Packet Capture Analyzer is a Windows Qt 6 desktop application for live packet capture,
protocol inspection, filtering, stream viewing, and packet export.

The application uses the existing Npcap/WinPcap-compatible capture backend and a Qt
Widgets UI. It supports Ethernet, IPv4, IPv6, TCP, UDP, and ARP parsing, with basic
DNS/mDNS decoding.

## Features

- Live capture from a selected network device
- Packet count or stop-button capture control
- Protocol capture filter: All, TCP, UDP, IPv4, IPv6, ARP, ICMP, ICMPv6
- Custom BPF capture filter
- Display filter for captured packets
- Sortable packet table with No., Time, Source, Destination, Protocol, Length, and Info
- Protocol color rules and packet bookmarks
- Detail tree for Ethernet, IPv4, IPv6, TCP, UDP, ARP, and DNS/mDNS fields
- Hex view with offset, 16-byte hex, ASCII preview, and Detail-field highlighting
- Basic TCP stream reconstruction
- Packet/second, bytes/second, protocol, and dropped-packet statistics
- Save capture as text, CSV, or PCAP
- Search, auto-scroll, right-click Copy/Filter/Follow actions
- Settings for switching between English/Traditional Chinese and light/dark themes

## Requirements

- Windows 10/11, 64-bit
- Qt 6.8.3 with MinGW 64-bit
- Qt-compatible MinGW 13.1 toolchain
- CMake 3.16 or newer
- Npcap SDK 1.17
- Npcap runtime installed on the target machine
- Administrator privileges may be required for live capture

The Qt SDK and toolchain used by this project are expected at:

```text
C:\Qt\6.8.3\mingw_64
C:\Qt\Tools\mingw1310_64
```

Npcap SDK headers are included in the repository:

```text
Npcap-SDK\Include
```

## Build

Configure the project from the repository root:

```powershell
$env:PATH = "C:\Qt\6.8.3\mingw_64\bin;C:\Qt\Tools\mingw1310_64\bin;$env:PATH"

cmake -S . -B build -G "MinGW Makefiles" `
  -DCMAKE_BUILD_TYPE=Release `
  -DCMAKE_PREFIX_PATH="C:/Qt/6.8.3/mingw_64" `
  -DCMAKE_CXX_COMPILER="C:/Qt/Tools/mingw1310_64/bin/g++.exe" `
  -DCMAKE_MAKE_PROGRAM="C:/Qt/Tools/mingw1310_64/bin/mingw32-make.exe"
```

Build:

```powershell
cmake --build build --config Release --parallel
```

The executable is created at:

```text
build\PacketCaptureQt.exe
```

Run the unit tests:

```powershell
ctest --test-dir build --output-on-failure
```

Pass `-DBUILD_TESTING=OFF` when configuring to skip them.

## Deploy Qt Runtime Files

Run `windeployqt` after a Release build:

```powershell
C:\Qt\6.8.3\mingw_64\bin\windeployqt.exe `
  --release --compiler-runtime build\PacketCaptureQt.exe
```

The executable and Qt DLLs/plugins must stay together in the same directory.

## Run

Start the application:

```powershell
.\build\PacketCaptureQt.exe
```

If no network devices appear:

1. Install Npcap or WinPcap-compatible runtime.
2. Run the application as Administrator.
3. The default Npcap options are sufficient; do not copy `Packet.dll` or `wpcap.dll` manually.

The Npcap runtime is not bundled with the release ZIP. Install it from the
[official Npcap website](https://npcap.com/#download).

## Usage

1. Select a network device.
2. Set the packet count, or 0 for no limit.
3. Select a protocol filter, or enter a custom BPF expression.
4. Click **Start Capture**.
5. Click **Stop Capture** to stop the active capture.
6. Select a packet to view Detail and Hex.
7. Use **Follow Stream** for a selected TCP packet.
8. Use **Save PCAP**, **Save CSV**, or **Save Log** to export data.
9. Use **Open PCAP** to inspect an existing PCAP or PCAPNG capture. Npcap is not required for this.
9. Use **Settings** in the lower-left corner to change the interface language and theme.

### Capture Filter

The Protocol filter is converted to a basic BPF expression:

```text
TCP     -> tcp
UDP     -> udp
IPv4    -> ip
IPv6    -> ip6
ARP     -> arp
ICMP    -> icmp
ICMPv6  -> icmp6
```

A custom BPF expression takes priority over the protocol selection. Examples:

```text
udp port 5353
tcp port 443
host 192.168.1.10
icmp or arp
```

### Display Filter

The display filter only filters the packet table; it does not change the capture.

Supported terms include:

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

Comma-separated terms are treated as OR:

```text
tcp, udp, dns
```

## Project Layout

```text
.
|-- CMakeLists.txt
|-- README.md
|-- UI/
|   |-- main.cpp
|   |-- mainwindow.cpp
|   |-- mainwindow.h
|   `-- mainwindow.ui
|-- include/
|   |-- PcapCapture.h
|   |-- PacketParser.h
|   |-- Packet.h
|   `-- ... protocol header files
`-- Npcap-SDK/
    `-- Include/
```

## Main Components

- `UI/mainwindow.ui`: Qt Designer UI layout
- `UI/mainwindow.cpp`: UI logic, model/view, filters, export, detail tree, Hex, and stream
- `UI/mainwindow.h`: MainWindow declarations
- `include/PcapCapture.h`: device enumeration, capture, BPF, callback, stop, and stats
- `include/PacketParser.h`: Ethernet, IPv4, IPv6, TCP, UDP, and ARP parsing
- `include/Packet.h`: parsed packet container and summary

## Known Limitations

- DNS/mDNS decoding is a focused parser for common Questions and Resource Records.
- Display filter syntax is intentionally simpler than Wireshark display filters.
- Follow Stream rebuilds the conversation in order, drops retransmissions and marks gaps.
  If the capture starts mid-connection, reordered data from before the first captured
  segment is skipped.
- IP fragments are not reassembled; fragments after the first are shown as IPv4 only.
- PCAP export uses classic PCAP format with microsecond timestamps.
- PCAP and PCAPNG files can be opened, but only PCAP can be saved. PCAPNG comments and name
  resolution data are not shown, and compressed files are not supported.
- By default a capture keeps the last 100,000 packets, up to 512 MB, and discards older ones.
  The number can be changed in Settings.
- At most 200,000 packets or 512 MB are loaded from a file.
- Capture statistics depend on the installed Npcap/WinPcap runtime.

## Troubleshooting

### CMake cannot find Qt6

Set `CMAKE_PREFIX_PATH` to the Qt 6.8.3 MinGW directory:

```text
C:/Qt/6.8.3/mingw_64
```

### CMake cannot find `pcap.h`

Confirm `Npcap-SDK/Include/pcap.h` exists, or set:

```text
-DNPCAP_SDK_INCLUDE_DIR=C:/Npcap-SDK/Include
```

### Application exits with missing DLL errors

Run `windeployqt` and keep the Qt DLLs/plugins next to `PacketCaptureQt.exe`.

### No devices are listed

- Install Npcap runtime.
- Run as Administrator.
- Confirm `C:\Windows\System32\Npcap` contains `Packet.dll` and `wpcap.dll`; reinstall Npcap if it does not.

### CMake Tools does not show GCC 13.1

The project can set the compiler directly in `.vscode/settings.json`:

```json
"cmake.configureSettings": {
  "CMAKE_PREFIX_PATH": "C:/Qt/6.8.3/mingw_64",
  "CMAKE_CXX_COMPILER": "C:/Qt/Tools/mingw1310_64/bin/g++.exe",
  "CMAKE_MAKE_PROGRAM": "C:/Qt/Tools/mingw1310_64/bin/mingw32-make.exe"
}
```
