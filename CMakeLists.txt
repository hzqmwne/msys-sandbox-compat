cmake_minimum_required(VERSION 3.25)
project(msys_sandbox_compat VERSION 0.1.2 LANGUAGES CXX)
if(NOT MSVC OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
  message(FATAL_ERROR "64-bit MSVC is required")
endif()
set(CMAKE_CXX_STANDARD 17)
string(REPLACE "/EHsc" "" CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}")
set(CMAKE_MSVC_RUNTIME_LIBRARY MultiThreaded)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lib")
foreach(configuration DEBUG RELEASE RELWITHDEBINFO MINSIZEREL)
  set(CMAKE_RUNTIME_OUTPUT_DIRECTORY_${configuration} "${CMAKE_BINARY_DIR}/bin")
endforeach()
add_compile_definitions(UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX)
add_compile_options($<$<COMPILE_LANGUAGE:CXX>:/W4> $<$<COMPILE_LANGUAGE:CXX>:/utf-8>)

option(BUILD_TESTING "Build regression suites and fixtures" OFF)
option(MSYS_SANDBOX_COMPAT_BUILD_TOOLS "Build and install the standalone PSEC launcher" OFF)
option(MSYS_SANDBOX_COMPAT_TOOLS_ONLY "Build the PSEC launcher without the shim or agent" OFF)
if(MSYS_SANDBOX_COMPAT_BUILD_TOOLS OR MSYS_SANDBOX_COMPAT_TOOLS_ONLY OR BUILD_TESTING)
  add_executable(psec-run tools/psec-run/main.cpp)
  target_include_directories(psec-run PRIVATE include third_party)
  target_compile_options(psec-run PRIVATE /EHsc)
  target_compile_definitions(psec-run PRIVATE MSYS_SANDBOX_COMPAT_VERSION="${PROJECT_VERSION}")
  target_link_libraries(psec-run PRIVATE ws2_32)
  set_target_properties(psec-run PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tools")
  foreach(configuration DEBUG RELEASE RELWITHDEBINFO MINSIZEREL)
    set_target_properties(psec-run PROPERTIES RUNTIME_OUTPUT_DIRECTORY_${configuration} "${CMAKE_BINARY_DIR}/tools")
  endforeach()
endif()
if(MSYS_SANDBOX_COMPAT_BUILD_TOOLS OR MSYS_SANDBOX_COMPAT_TOOLS_ONLY)
  install(TARGETS psec-run RUNTIME DESTINATION bin COMPONENT Runtime)
endif()
if(MSYS_SANDBOX_COMPAT_TOOLS_ONLY)
  return()
endif()

if(CMAKE_GENERATOR_PLATFORM MATCHES "^ARM64EC($|,)" OR
   CMAKE_CXX_COMPILER_ARCHITECTURE_ID STREQUAL "ARM64EC")
  if(CMAKE_VERSION VERSION_LESS "3.26")
    message(FATAL_ERROR "The ARM64EC build requires CMake 3.26 or later for ASM_MARMASM")
  endif()
  enable_language(ASM_MARMASM)
  set(agent_asm src/agent/freestanding_arm64.asm src/agent/freestanding_arm64ec.cpp)
  set_source_files_properties(src/agent/freestanding_arm64.asm PROPERTIES
    COMPILE_OPTIONS "-predefine;MSYS_ARM64EC SETL {TRUE}")
  set(agent_resource_id 103)
elseif(CMAKE_CXX_COMPILER_ARCHITECTURE_ID STREQUAL "ARM64")
  if(CMAKE_VERSION VERSION_LESS "3.26")
    message(FATAL_ERROR "The native ARM64 build requires CMake 3.26 or later for ASM_MARMASM")
  endif()
  enable_language(ASM_MARMASM)
  set(agent_asm src/agent/freestanding_arm64.asm)
  set(agent_resource_id 102)
elseif(CMAKE_CXX_COMPILER_ARCHITECTURE_ID STREQUAL "x64")
  enable_language(ASM_MASM)
  set(agent_asm src/agent/stack_probe.asm)
  set(agent_resource_id 101)
else()
  message(FATAL_ERROR "The shim and agent require AMD64, ARM64 or ARM64EC")
endif()

# Shared sources are compiled separately under each target's CRT/stack rules.
function(add_compat_hook_backend target)
  # Select a relocation backend here; its types/dependencies stay out of callers.
  set(detours_disasm "${PROJECT_SOURCE_DIR}/third_party/detours/disasm.cpp")
  target_sources(${target} PRIVATE "${PROJECT_SOURCE_DIR}/src/core/hook_detours.cpp"
    "${PROJECT_SOURCE_DIR}/src/core/hook_detours_arm64.cpp"
    "${detours_disasm}")
  target_include_directories(${target} PRIVATE "${PROJECT_SOURCE_DIR}/third_party")
  set_source_files_properties("${detours_disasm}" PROPERTIES
    COMPILE_DEFINITIONS "DETOURS_X64_OFFLINE_LIBRARY;MSYS_COMPAT_DETOURS_X64")
endfunction()
set(compat_core src/core/identify.cpp src/core/process.cpp src/core/image_layout.cpp)
add_library(msys-sandbox-compat-agent SHARED ${compat_core}
  src/core/security_context.cpp src/core/object_security.cpp
  src/agent/hooks.cpp src/agent/ipc_hooks.cpp src/agent/image_hooks.cpp
  src/agent/security_hooks.cpp src/agent/startup.cpp src/agent/memory.cpp ${agent_asm})
add_compat_hook_backend(msys-sandbox-compat-agent)
target_include_directories(msys-sandbox-compat-agent PRIVATE include)
target_compile_options(msys-sandbox-compat-agent PRIVATE $<$<COMPILE_LANGUAGE:CXX>:/GS-> $<$<COMPILE_LANGUAGE:CXX>:/GR-> $<$<COMPILE_LANGUAGE:CXX>:/Zl> $<$<COMPILE_LANGUAGE:CXX>:/Oi-> $<$<COMPILE_LANGUAGE:CXX>:/EHs-c->)
target_link_options(msys-sandbox-compat-agent PRIVATE /NODEFAULTLIB /NOENTRY /INCREMENTAL:NO /GUARD:NO /DYNAMICBASE)
# Keep the normal probe threshold: do not call __chkstk in every small hook
# frame on MSYS-managed secondary-thread stacks.
target_compile_options(msys-sandbox-compat-agent PRIVATE $<$<COMPILE_LANGUAGE:CXX>:/Gs4096>)
add_executable(verify-agent-image EXCLUDE_FROM_ALL tools/verify-agent-image.cpp src/host/agent_image.cpp)
target_include_directories(verify-agent-image PRIVATE include src/host)
target_compile_options(verify-agent-image PRIVATE /EHsc)
set(agent_validation_stamp "${CMAKE_CURRENT_BINARY_DIR}/agent-verified-$<CONFIG>.stamp")
add_custom_command(OUTPUT "${agent_validation_stamp}"
  COMMAND "$<TARGET_FILE:verify-agent-image>" "$<TARGET_FILE:msys-sandbox-compat-agent>"
  COMMAND "${CMAKE_COMMAND}" -E touch "${agent_validation_stamp}"
  DEPENDS verify-agent-image msys-sandbox-compat-agent
  COMMENT "Checking the linked agent DLL" VERBATIM)
add_custom_target(check-agent-image DEPENDS "${agent_validation_stamp}")

function(add_compat_host target)
  add_executable(${target} ${compat_core} src/host/main.cpp src/host/platform.cpp
    src/host/security.cpp src/host/bootstrap.cpp src/host/agent_image.cpp src/host/target_image.cpp)
  add_compat_hook_backend(${target})
  target_include_directories(${target} PRIVATE include)
  target_compile_options(${target} PRIVATE $<$<COMPILE_LANGUAGE:CXX>:/EHsc>)
  target_compile_definitions(${target} PRIVATE MSYS_SANDBOX_COMPAT_VERSION="${PROJECT_VERSION}")
  target_link_libraries(${target} PRIVATE advapi32 userenv onecore)
  add_dependencies(${target} check-agent-image)
endfunction()
add_compat_host(msys-sandbox-compat)

enable_language(RC)
set(agent_resource_template "${CMAKE_CURRENT_BINARY_DIR}/agent-resource-$<CONFIG>.rc.in")
set(agent_resource "${CMAKE_CURRENT_BINARY_DIR}/agent-resource-$<CONFIG>.rc")
file(GENERATE OUTPUT "${agent_resource_template}" CONTENT
  "${agent_resource_id} RCDATA \"$<TARGET_FILE:msys-sandbox-compat-agent>\"\n")
add_custom_command(OUTPUT "${agent_resource}"
  COMMAND "${CMAKE_COMMAND}" -E copy "${agent_resource_template}" "${agent_resource}"
  COMMAND "${CMAKE_COMMAND}" -E touch "${agent_resource}"
  DEPENDS "${agent_resource_template}" "${agent_validation_stamp}"
  COMMENT "Embedding the verified agent DLL" VERBATIM)
add_compat_host(msys-sandbox-compat-shim)
target_sources(msys-sandbox-compat-shim PRIVATE "${agent_resource}")
target_compile_definitions(msys-sandbox-compat-shim PRIVATE MSYS_SANDBOX_COMPAT_EMBEDDED)
include(CTest)
if(BUILD_TESTING)
  add_subdirectory(tests)
endif()
install(TARGETS msys-sandbox-compat-shim RUNTIME DESTINATION bin COMPONENT Runtime)
install(FILES LICENSE DESTINATION . COMPONENT Runtime)
install(FILES README.md README.zh-CN.md CHANGELOG.md CHANGELOG.zh-CN.md
  DESTINATION share/msys-sandbox-compat)
install(DIRECTORY docs/ DESTINATION share/msys-sandbox-compat/docs FILES_MATCHING PATTERN "*.md")
install(FILES third_party/LICENSE.nlohmann third_party/LICENSE.mxc third_party/LICENSE.flatbuffers
  third_party/LICENSE.detours
  DESTINATION share/msys-sandbox-compat/licenses COMPONENT Runtime)
