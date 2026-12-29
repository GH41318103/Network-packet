#include "include/PcapCapture.h"
#include <iostream>
#include <string>

int main() {
    std::string error;
    auto devices = PcapCapture::listDevices(error);
    if (!error.empty()) {
        std::cerr << error << std::endl;
    }
    if (devices.empty()) {
        std::cerr << "No network devices found. Please install WinPcap/Npcap and run as administrator." << std::endl;
        return 1;
    }

    std::cout << "Available devices:" << std::endl;
    for (size_t i = 0; i < devices.size(); ++i) {
        std::cout << i << ": " << devices[i].name << " - " << devices[i].description;
        if (devices[i].isLoopback) {
            std::cout << " [loopback]";
        }
        std::cout << std::endl;
    }

    std::cout << "Enter device index to capture from (or -1 to auto-select first non-loopback): ";
    int index = -1;
    std::cin >> index;
    if (index < 0) {
        index = -1;
        for (size_t i = 0; i < devices.size(); ++i) {
            if (!devices[i].isLoopback) {
                index = static_cast<int>(i);
                break;
            }
        }
        if (index < 0) {
            std::cerr << "No non-loopback devices found. Please choose a device manually." << std::endl;
            return 1;
        }
        std::cout << "Auto-selected device " << index << ": " << devices[index].name << std::endl;
    }
    if (index < 0 || static_cast<size_t>(index) >= devices.size()) {
        std::cerr << "Invalid device selection." << std::endl;
        return 1;
    }

    PcapCapture capture;
    if (!capture.openDevice(devices[index].name)) {
        std::cerr << "Failed to open device: " << capture.lastError() << std::endl;
        return 1;
    }

    std::cout << "Capturing packets on " << devices[index].name << "... Press Ctrl+C to stop." << std::endl;
    capture.capture();

    return 0;
}
