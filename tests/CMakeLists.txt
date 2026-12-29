find_package(Qt6 REQUIRED COMPONENTS Test)

add_executable(PacketAnalysisTests
    tst_packetanalysis.cpp
    ${PROJECT_SOURCE_DIR}/core/CaptureExport.cpp
    ${PROJECT_SOURCE_DIR}/core/CaptureImport.cpp
    ${PROJECT_SOURCE_DIR}/core/PacketAnalysis.cpp
    ${PROJECT_SOURCE_DIR}/core/PacketInfo.cpp
    ${PROJECT_SOURCE_DIR}/core/TcpStream.cpp
)

target_include_directories(PacketAnalysisTests PRIVATE
    ${PROJECT_SOURCE_DIR}/core
    ${PROJECT_SOURCE_DIR}/include
)

target_link_libraries(PacketAnalysisTests PRIVATE Qt6::Core Qt6::Test)

add_test(NAME PacketAnalysisTests COMMAND PacketAnalysisTests)
# Without a console, Qt Test on Windows does not print its results unless forced to.
set_tests_properties(PacketAnalysisTests PROPERTIES
    ENVIRONMENT "QT_FORCE_STDERR_LOGGING=1"
)
