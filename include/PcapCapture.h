#pragma once

#include "PacketParser.h"
#include <winsock2.h>
#include <Windows.h>
#include <pcap.h>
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

    static std::vector<Device> listDevices() {
        std::vector<Device> devices;
        std::string loadError;
        if (!ensureLoaded(loadError)) {
            std::cerr << loadError << std::endl;
            return devices;
        }

        char errbuf[PCAP_ERRBUF_SIZE];
        pcap_if_t* alldevs = nullptr;

        if (pcap_findalldevsPtr(&alldevs, errbuf) != 0) {
            std::cerr << "pcap_findalldevs error: " << errbuf << std::endl;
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
    using PcapStatsFn = int(__cdecl*)(pcap_t*, pcap_stat*);

    static bool ensureLoaded(std::string& error) {
        if (pcapLoaded) {
            return true;
        }

        packetModule = LoadLibraryA("packet.dll");
        if (!packetModule) {
            error = "Unable to load packet.dll.";
            return false;
        }

        wpcapModule = LoadLibraryA("wpcap.dll");
        if (!wpcapModule) {
            error = "Unable to load wpcap.dll.";
            return false;
        }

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
            !loadFunction(wpcapModule, "pcap_stats", pcap_statsPtr, error)) {
            return false;
        }

        pcapLoaded = true;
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
        capturedPacket.packet = parser.parse(packetBytes);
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
    bool stopRequested = false;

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
    inline static PcapStatsFn pcap_statsPtr = nullptr;
};
