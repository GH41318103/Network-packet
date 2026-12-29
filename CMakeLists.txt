cmake_minimum_required(VERSION 3.16)

project(PacketCaptureQt LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTOUIC ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

find_package(Qt6 REQUIRED COMPONENTS Widgets LinguistTools)

set(NPCAP_SDK_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/Npcap-SDK/Include" CACHE PATH "Npcap SDK include directory")

add_executable(PacketCaptureQt
    UI/main.cpp
    UI/mainwindow.cpp
    UI/mainwindow.h
    UI/mainwindow.ui
    core/CaptureExport.cpp
    core/CaptureExport.h
    core/CaptureImport.cpp
    core/CaptureImport.h
    core/CaptureStatistics.h
    core/PacketAnalysis.cpp
    core/PacketAnalysis.h
    core/PacketInfo.cpp
    core/PacketInfo.h
    core/PacketRetention.h
    core/TcpStream.cpp
    core/TcpStream.h
)

target_include_directories(PacketCaptureQt PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/core
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${NPCAP_SDK_INCLUDE_DIR}
)

target_link_libraries(PacketCaptureQt PRIVATE Qt6::Widgets)

qt_add_translations(PacketCaptureQt
    TS_FILES translations/PacketCaptureAnalyzer_zh_TW.ts
)

include(CTest)
if(BUILD_TESTING)
    add_subdirectory(tests)
endif()
