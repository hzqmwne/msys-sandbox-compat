cmake_minimum_required(VERSION 3.25)
project(legacy_startup_capture LANGUAGES CXX)

add_executable(legacy-startup-capture main.cpp)
target_compile_features(legacy-startup-capture PRIVATE cxx_std_17)
set_property(TARGET legacy-startup-capture PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded")

add_executable(debug-bridge ../../fixtures/native-bridge.cpp)
target_include_directories(debug-bridge PRIVATE ../../../include)
target_compile_features(debug-bridge PRIVATE cxx_std_17)
target_compile_definitions(debug-bridge PRIVATE LEGACY_STARTUP_DEBUG_BRIDGE)
target_link_libraries(debug-bridge PRIVATE advapi32)
set_target_properties(debug-bridge PROPERTIES OUTPUT_NAME native-bridge MSVC_RUNTIME_LIBRARY MultiThreaded)