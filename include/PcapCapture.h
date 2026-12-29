#pragma once

#include "PacketParser.h"
#include <winsock2.h>
#include <Windows.h>
#include <pcap.h>
#include <atomic>
#include <functional>
#include <iostream>
#include <string>
#include <utility>
#include <vector>

class PcapCapture {
public:
    struct CapturedPacket {
        Packet packet;
        long long timestampSeconds = 0;
        long timestampMicroseconds = 0;
        uint32_t capturedLength = 0;
        uint32_t originalLength = 0;
    };

    struct CaptureStats {
        uint32_t received = 0;
        uint32_t dropped = 0;
        uint32_t interfaceDropped = 0;
    };

    struct Device {
        std::string name;
        std::string description;
        bool isLoopback = false;
    };

    PcapCapture() = default;
    ~PcapCapture() {
        closeDevice();
    }

    // Loads the Npcap runtime if needed. A failed load can be retried, for example
    // after the user installs Npcap.
    static bool ensureLoaded(std::string& error) {
        if (pcapLoaded) {
            return true;
        }
        if (!loadModules(error)) {
            return false;
        }
        if (!loadFunctions(error)) {
            unloadModules();
            return false;
        }
        pcapLoaded = true;
        return true;
    }

    // An empty result with an empty error means that there are no devices.
    static std::vector<Device> listDevices(std::string& error) {
        std::vector<Device> devices;
        error.clear();
        if (!ensureLoaded(error)) {
            return devices;
        }

        char errbuf[PCAP_ERRBUF_SIZE];
        pcap_if_t* alldevs = nullptr;

        if (pcap_findalldevsPtr(&alldevs, errbuf) != 0) {
            error = errbuf;
            return devices;
        }

        for (pcap_if_t* d = alldevs; d != nullptr; d = d->next) {
            Device device;
            device.name = d->name ? d->name : "";
            device.description = d->description ? d->description : "(no description)";
            device.isLoopback = (d->flags & PCAP_IF_LOOPBACK) != 0;
            devices.push_back(device);
        }

        pcap_freealldevsPtr(alldevs);
        return devices;
    }

    bool openDevice(const std::string& deviceName, const std::string& filterExpression = "", int snaplen = 65536, bool promiscuous = true, int timeoutMs = 1000) {
        std::string loadError;
        if (!ensureLoaded(loadError)) {
            errorMessage = loadError;
            return false;
        }

        char errbuf[PCAP_ERRBUF_SIZE];
        stopRequested = false;
        handle = pcap_open_livePtr(deviceName.c_str(), snaplen, promiscuous ? 1 : 0, timeoutMs, errbuf);
        if (!handle) {
            errorMessage = errbuf;
            return false;
        }
        linkType = pcap_datalinkPtr(handle);

        if (!filterExpression.empty()) {
            bpf_program filterProgram;
            bpf_u_int32 net = 0;
            bpf_u_int32 mask = 0;
            if (pcap_lookupnetPtr(deviceName.c_str(), &net, &mask, errbuf) == -1) {
                mask = 0xFFFFFF00;
            }
            if (pcap_compilePtr(handle, &filterProgram, filterExpression.c_str(), 1, mask) == -1) {
                errorMessage = pcap_geterrPtr(handle);
                pcap_closePtr(handle);
                handle = nullptr;
                return false;
            }
            if (pcap_setfilterPtr(handle, &filterProgram) == -1) {
                errorMessage = pcap_geterrPtr(handle);
                pcap_freecodePtr(&filterProgram);
                pcap_closePtr(handle);
                handle = nullptr;
                return false;
            }
            pcap_freecodePtr(&filterProgram);
        }

        return true;
    }

    void closeDevice() {
        if (handle) {
            pcap_closePtr(handle);
            handle = nullptr;
        }
    }

    bool isOpen() const {
        return handle != nullptr;
    }

    void setPacketCallback(std::function<void(const CapturedPacket&)> callback) {
        packetCallback = std::move(callback);
    }

    void stopCapture() {
        stopRequested = true;
        if (handle && pcap_breakloopPtr) {
            pcap_breakloopPtr(handle);
        }
    }

    bool isStopRequested() const {
        return stopRequested;
    }

    CaptureStats captureStats() const {
        CaptureStats result;
        if (!handle || !pcap_statsPtr) {
            return result;
        }

        pcap_stat stats{};
        if (pcap_statsPtr(handle, &stats) == 0) {
            result.received = stats.ps_recv;
            result.dropped = stats.ps_drop;
            result.interfaceDropped = stats.ps_ifdrop;
        }
        return result;
    }

    bool capture(int packetCount = 0) {
        if (!handle) {
            std::cerr << "Capture device is not open." << std::endl;
            return false;
        }

        if (packetCount <= 0) {
            if (pcap_loopPtr(handle, 0, &PcapCapture::packetHandler, reinterpret_cast<u_char*>(this)) < 0) {
                if (stopRequested) {
                    return true;
                }
                errorMessage = std::string("pcap_loop failed: ") + pcap_geterrPtr(handle);
                std::cerr << errorMessage << std::endl;
                return false;
            }
        } else {
            if (pcap_loopPtr(handle, packetCount, &PcapCapture::packetHandler, reinterpret_cast<u_char*>(this)) < 0) {
                if (stopRequested) {
                    return true;
                }
                errorMessage = std::string("pcap_loop failed: ") + pcap_geterrPtr(handle);
                std::cerr << errorMessage << std::endl;
                return false;
            }
        }

        return true;
    }

    const std::string& lastError() const {
        return errorMessage;
    }

private:
    using PcapFindAllDevsFn = int(__cdecl*)(pcap_if_t**, char*);
    using PcapFreeAllDevsFn = void(__cdecl*)(pcap_if_t*);
    using PcapOpenLiveFn = pcap_t*(__cdecl*)(const char*, int, int, int, char*);
    using PcapLookupNetFn = int(__cdecl*)(const char*, bpf_u_int32*, bpf_u_int32*, char*);
    using PcapCompileFn = int(__cdecl*)(pcap_t*, bpf_program*, const char*, int, bpf_u_int32);
    using PcapSetFilterFn = int(__cdecl*)(pcap_t*, bpf_program*);
    using PcapFreeCodeFn = void(__cdecl*)(bpf_program*);
    using PcapGetErrFn = char*(__cdecl*)(pcap_t*);
    using PcapCloseFn = void(__cdecl*)(pcap_t*);
    using PcapLoopFn = int(__cdecl*)(pcap_t*, int, pcap_handler, u_char*);
    using PcapBreakLoopFn = void(__cdecl*)(pcap_t*);
    using PcapDatalinkFn = int(__cdecl*)(pcap_t*);
    using PcapStatsFn = int(__cdecl*)(pcap_t*, pcap_stat*);

    // Only trusted directories are searched, never the current directory or PATH,
    // so that a planted wpcap.dll cannot be picked up.
    static bool loadModules(std::string& error) {
        const std::wstring system = systemDirectory();
        const std::wstring application = applicationDirectory();
        DWORD lastError = ERROR_MOD_NOT_FOUND;
        for (const std::wstring& directory :
             {system.empty() ? system : system + L"\\Npcap", // Default Npcap installation
              system,                                        // WinPcap-compatible mode
              application}) {                                // DLLs copied next to the program
            if (directory.empty()) {
                continue;
            }
            // wpcap.dll depends on packet.dll, so both must come from the same directory.
            packetModule = loadModule(directory + L"\\Packet.dll");
            wpcapModule = packetModule ? loadModule(directory + L"\\wpcap.dll") : nullptr;
            if (wpcapModule) {
                return true;
            }
            const DWORD code = GetLastError();
            if (code != ERROR_MOD_NOT_FOUND) {
                lastError = code; // More informative than "not found" elsewhere.
            }
            unloadModules();
        }
        error = "Unable to load Packet.dll and wpcap.dll (Windows error " +
                std::to_string(lastError) + ").";
        return false;
    }

    static HMODULE loadModule(const std::wstring& path) {
        return LoadLibraryExW(path.c_str(), nullptr,
                              LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    }

    static void unloadModules() {
        if (wpcapModule) {
            FreeLibrary(wpcapModule);
            wpcapModule = nullptr;
        }
        if (packetModule) {
            FreeLibrary(packetModule);
            packetModule = nullptr;
        }
    }

    static std::wstring systemDirectory() {
        wchar_t buffer[MAX_PATH];
        const UINT length = GetSystemDirectoryW(buffer, MAX_PATH);
        return length > 0 && length < MAX_PATH ? std::wstring(buffer, length) : std::wstring();
    }

    static std::wstring applicationDirectory() {
        std::wstring path(32768, L'\0'); // Longest path Windows supports
        path.resize(GetModuleFileNameW(nullptr, &path[0], static_cast<DWORD>(path.size())));
        const size_t separator = path.find_last_of(L'\\');
        return separator == std::wstring::npos ? std::wstring() : path.substr(0, separator);
    }

    static bool loadFunctions(std::string& error) {
        if (!loadFunction(wpcapModule, "pcap_findalldevs", pcap_findalldevsPtr, error) ||
            !loadFunction(wpcapModule, "pcap_freealldevs", pcap_freealldevsPtr, error) ||
            !loadFunction(wpcapModule, "pcap_open_live", pcap_open_livePtr, error) ||
            !loadFunction(wpcapModule, "pcap_lookupnet", pcap_lookupnetPtr, error) ||
            !loadFunction(wpcapModule, "pcap_compile", pcap_compilePtr, error) ||
            !loadFunction(wpcapModule, "pcap_setfilter", pcap_setfilterPtr, error) ||
            !loadFunction(wpcapModule, "pcap_freecode", pcap_freecodePtr, error) ||
            !loadFunction(wpcapModule, "pcap_geterr", pcap_geterrPtr, error) ||
            !loadFunction(wpcapModule, "pcap_close", pcap_closePtr, error) ||
            !loadFunction(wpcapModule, "pcap_loop", pcap_loopPtr, error) ||
            !loadFunction(wpcapModule, "pcap_breakloop", pcap_breakloopPtr, error) ||
            !loadFunction(wpcapModule, "pcap_datalink", pcap_datalinkPtr, error) ||
            !loadFunction(wpcapModule, "pcap_stats", pcap_statsPtr, error)) {
            return false;
        }
        return true;
    }

    template <typename T>
    static bool loadFunction(HMODULE module, const char* name, T& functionPtr, std::string& error) {
        functionPtr = reinterpret_cast<T>(GetProcAddress(module, name));
        if (!functionPtr) {
            error = std::string("Unable to load function: ") + name;
            return false;
        }
        return true;
    }

    static void packetHandler(u_char* user, const struct pcap_pkthdr* header, const u_char* packetData) {
        auto* self = reinterpret_cast<PcapCapture*>(user);
        if (!self) {
            return;
        }
        self->processPacket(header, packetData);
    }

    void processPacket(const struct pcap_pkthdr* header, const u_char* packetData) {
        if (!header || !packetData) {
            return;
        }

        std::vector<uint8_t> packetBytes(packetData, packetData + header->caplen);
        CapturedPacket capturedPacket;
        capturedPacket.packet = parser.parse(packetBytes, linkType);
        capturedPacket.timestampSeconds = header->ts.tv_sec;
        capturedPacket.timestampMicroseconds = header->ts.tv_usec;
        capturedPacket.capturedLength = header->caplen;
        capturedPacket.originalLength = header->len;

        if (packetCallback) {
            packetCallback(capturedPacket);
        } else {
            std::cout << capturedPacket.packet.summary() << std::endl;
        }
    }

    pcap_t* handle = nullptr;
    std::string errorMessage;
    PacketParser parser;
    std::function<void(const CapturedPacket&)> packetCallback;
    int linkType = LinkType::Ethernet;
    std::atomic_bool stopRequested{false};

    inline static bool pcapLoaded = false;
    inline static HMODULE packetModule = nullptr;
    inline static HMODULE wpcapModule = nullptr;
    inline static PcapFindAllDevsFn pcap_findalldevsPtr = nullptr;
    inline static PcapFreeAllDevsFn pcap_freealldevsPtr = nullptr;
    inline static PcapOpenLiveFn pcap_open_livePtr = nullptr;
    inline static PcapLookupNetFn pcap_lookupnetPtr = nullptr;
    inline static PcapCompileFn pcap_compilePtr = nullptr;
    inline static PcapSetFilterFn pcap_setfilterPtr = nullptr;
    inline static PcapFreeCodeFn pcap_freecodePtr = nullptr;
    inline static PcapGetErrFn pcap_geterrPtr = nullptr;
    inline static PcapCloseFn pcap_closePtr = nullptr;
    inline static PcapLoopFn pcap_loopPtr = nullptr;
    inline static PcapBreakLoopFn pcap_breakloopPtr = nullptr;
    inline static PcapDatalinkFn pcap_datalinkPtr = nullptr;
    inline static PcapStatsFn pcap_statsPtr = nullptr;
};
