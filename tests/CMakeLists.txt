set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/bin")
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/bin")
foreach(configuration DEBUG RELEASE RELWITHDEBINFO MINSIZEREL)
  set(CMAKE_RUNTIME_OUTPUT_DIRECTORY_${configuration} "${CMAKE_CURRENT_BINARY_DIR}/bin")
endforeach()
add_executable(native-bridge fixtures/native-bridge.cpp)
target_link_libraries(native-bridge PRIVATE advapi32)
target_include_directories(native-bridge PRIVATE ../include)
target_compile_options(native-bridge PRIVATE /EHsc)
# The other integration fixtures link against x64 POSIX import libraries.
if(CMAKE_CXX_COMPILER_ARCHITECTURE_ID MATCHES "^ARM64(EC)?$")
  return()
endif()

add_executable(native-probe fixtures/native-probe.cpp)
add_executable(appcontainer-run fixtures/appcontainer-run.cpp)
target_link_libraries(appcontainer-run PRIVATE advapi32 userenv)
add_executable(restricted-run fixtures/restricted-run.cpp)
add_executable(stdio-probe fixtures/stdio-probe.cpp)
add_executable(conpty-resize-probe fixtures/conpty-resize.cpp)
target_link_libraries(restricted-run PRIVATE advapi32)
target_link_libraries(native-probe PRIVATE advapi32)
foreach(target native-probe appcontainer-run restricted-run stdio-probe conpty-resize-probe)
  target_include_directories(${target} PRIVATE ../include)
  target_compile_options(${target} PRIVATE /EHsc)
endforeach()

set(msys_test_import "${CMAKE_CURRENT_BINARY_DIR}/msys-runtime-test.lib")
add_custom_command(OUTPUT "${msys_test_import}"
  COMMAND "${CMAKE_AR}" /nologo /machine:x64 "/def:${CMAKE_CURRENT_SOURCE_DIR}/fixtures/msys-test.def" "/out:${msys_test_import}"
  DEPENDS fixtures/msys-test.def VERBATIM)
add_library(late-msys-helper SHARED fixtures/late-module.cpp "${msys_test_import}")
target_include_directories(late-msys-helper PRIVATE ../include)
target_link_libraries(late-msys-helper PRIVATE "${msys_test_import}")
target_link_options(late-msys-helper PRIVATE /BASE:0x63002000000 /DYNAMICBASE:NO /INCREMENTAL:NO)
add_library(late-msys-module SHARED fixtures/late-wrapper.cpp)
target_link_libraries(late-msys-module PRIVATE late-msys-helper "${msys_test_import}")
target_link_options(late-msys-module PRIVATE /BASE:0x63000000000 /DYNAMICBASE:NO /INCREMENTAL:NO)
add_library(late-aslr-module SHARED fixtures/late-wrapper.cpp)
target_link_libraries(late-aslr-module PRIVATE late-msys-helper "${msys_test_import}")
target_link_options(late-aslr-module PRIVATE /BASE:0x63000000000 /DYNAMICBASE /INCREMENTAL:NO)
add_library(late-low-module SHARED fixtures/late-wrapper.cpp)
target_link_libraries(late-low-module PRIVATE late-msys-helper "${msys_test_import}")
target_link_options(late-low-module PRIVATE /BASE:0x34000000 /DYNAMICBASE:NO /INCREMENTAL:NO)

add_library(import-name-runtime SHARED fixtures/import-name-runtime.cpp)
add_executable(import-name-client fixtures/import-name-client.cpp)
add_executable(import-name-fixed fixtures/import-name-client.cpp)
target_link_options(import-name-fixed PRIVATE /BASE:0x170000000 /DYNAMICBASE:NO /HIGHENTROPYVA:NO /FIXED:NO)
foreach(target import-name-client import-name-fixed)
  target_link_libraries(${target} PRIVATE import-name-runtime)
endforeach()
set_target_properties(import-name-runtime PROPERTIES OUTPUT_NAME msys-2.0)
foreach(target import-name-runtime import-name-client import-name-fixed)
  set_target_properties(${target} PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_RUNTIME_OUTPUT_DIRECTORY}/import-name")
  foreach(configuration DEBUG RELEASE RELWITHDEBINFO MINSIZEREL)
    set_target_properties(${target} PROPERTIES RUNTIME_OUTPUT_DIRECTORY_${configuration} "${CMAKE_RUNTIME_OUTPUT_DIRECTORY}/import-name")
  endforeach()
endforeach()

# Integration tests create PSEC instances or restricted tokens and must run in
# a host that permits their creation. They share runtime fixtures, so serialize.
find_program(MSYS_SANDBOX_COMPAT_POWERSHELL NAMES pwsh powershell)
if(MSYS_SANDBOX_COMPAT_POWERSHELL)
  set(test_powershell "${MSYS_SANDBOX_COMPAT_POWERSHELL}" -NoProfile -ExecutionPolicy Bypass)
  add_test(NAME ordinary.startup COMMAND ${test_powershell}
    -File "${CMAKE_CURRENT_SOURCE_DIR}/startup.ps1"
    -BinaryDirectory "$<TARGET_FILE_DIR:msys-sandbox-compat>")
  set_tests_properties(ordinary.startup PROPERTIES RUN_SERIAL TRUE TIMEOUT 180)
  foreach(suite verify scope modules conpty conpty-resize terminal-session stdio late-package process-chain git-hook shim psec-run)
    add_test(NAME psec.${suite} COMMAND ${test_powershell}
      -File "${CMAKE_CURRENT_SOURCE_DIR}/${suite}.ps1"
      -BinaryDirectory "$<TARGET_FILE_DIR:msys-sandbox-compat>")
    set_tests_properties(psec.${suite} PROPERTIES RUN_SERIAL TRUE TIMEOUT 180)
  endforeach()
  foreach(mode WriteRestricted FullRestricted)
    add_test(NAME token.${mode} COMMAND ${test_powershell}
      -File "${CMAKE_CURRENT_SOURCE_DIR}/process-chain.ps1" -Environment "${mode}"
      -BinaryDirectory "$<TARGET_FILE_DIR:msys-sandbox-compat>")
    set_tests_properties(token.${mode} PROPERTIES RUN_SERIAL TRUE TIMEOUT 180)
    add_test(NAME token.conpty.${mode} COMMAND ${test_powershell}
      -File "${CMAKE_CURRENT_SOURCE_DIR}/conpty.ps1" -Environment "${mode}"
      -BinaryDirectory "$<TARGET_FILE_DIR:msys-sandbox-compat>")
    set_tests_properties(token.conpty.${mode} PROPERTIES RUN_SERIAL TRUE TIMEOUT 180)
    add_test(NAME token.git-hook.${mode} COMMAND ${test_powershell}
      -File "${CMAKE_CURRENT_SOURCE_DIR}/git-hook.ps1" -Environment "${mode}"
      -BinaryDirectory "$<TARGET_FILE_DIR:msys-sandbox-compat>")
    set_tests_properties(token.git-hook.${mode} PROPERTIES RUN_SERIAL TRUE TIMEOUT 180)
  endforeach()
  foreach(mode Psec WriteRestricted FullRestricted)
    foreach(suite process-chain conpty)
      add_test(NAME relay.${mode}.${suite} COMMAND ${test_powershell}
        -File "${CMAKE_CURRENT_SOURCE_DIR}/${suite}.ps1" -Environment "${mode}" -NativeRelay
        -BinaryDirectory "$<TARGET_FILE_DIR:msys-sandbox-compat>")
      set_tests_properties(relay.${mode}.${suite} PROPERTIES RUN_SERIAL TRUE TIMEOUT 180)
    endforeach()
  endforeach()
endif()
set(serial_only "loader-heap:off,heap-window:off,exe-placement:off,dll-placement:off,named-objects:off,process-dacl:off,token-dacl:off")
foreach(mode on off auto)
  set(threads 0)
  if(mode STREQUAL "on" OR (mode STREQUAL "auto" AND agent_resource_id EQUAL 103))
    set(threads 1)
  endif()
  add_test(NAME serial-loader.root.${mode} COMMAND msys-sandbox-compat-shim --terminal=inherit
    --propagation=off "--modules=${serial_only},serial-loader:${mode}" --
    "$<TARGET_FILE:import-name-client>" --loader-threads ${threads})
endforeach()
add_test(NAME serial-loader.relay COMMAND msys-sandbox-compat-shim --terminal=inherit
  "--modules=${serial_only},serial-loader:on" -- "$<TARGET_FILE:native-bridge>" --relay --suspended 0
  "$<TARGET_FILE:import-name-client>" --loader-threads 1)
add_test(NAME serial-loader.with-heap COMMAND msys-sandbox-compat-shim --terminal=inherit
  --modules=serial-loader:on -- "$<TARGET_FILE:import-name-client>" --loader-threads 1)

add_test(NAME loader-heap.handoff COMMAND msys-sandbox-compat-shim --terminal=inherit
  --propagation=off --modules=loader-heap:on,dll-placement:off --
  "$<TARGET_FILE:import-name-client>" --loader-heap)

add_executable(identify-test unit/identify-test.cpp ../src/core/identify.cpp)
target_include_directories(identify-test PRIVATE ../include)
target_compile_options(identify-test PRIVATE /EHsc)
add_test(NAME identify COMMAND identify-test)
add_executable(object-security-test unit/object-security-test.cpp ../src/core/object_security.cpp
  ../src/core/security_context.cpp)
target_include_directories(object-security-test PRIVATE ../include)
target_compile_options(object-security-test PRIVATE /EHsc)
target_link_libraries(object-security-test PRIVATE advapi32)
add_test(NAME object-security COMMAND object-security-test)
set(hook_test_core ${compat_core})
list(TRANSFORM hook_test_core PREPEND "${PROJECT_SOURCE_DIR}/")
add_executable(inline-hook-test unit/inline-hook-test.cpp ${hook_test_core})
add_compat_hook_backend(inline-hook-test)
target_include_directories(inline-hook-test PRIVATE ../include)
target_compile_options(inline-hook-test PRIVATE /EHsc)
add_test(NAME inline-hook COMMAND inline-hook-test "$<TARGET_FILE:import-name-client>"
  "$<TARGET_FILE:msys-sandbox-compat-agent>")
add_executable(stream-write-test unit/stream-write-test.cpp)
target_include_directories(stream-write-test PRIVATE ../src/host)
add_test(NAME stream-write COMMAND stream-write-test)
add_executable(conpty-input-test unit/conpty-input-test.cpp)
target_include_directories(conpty-input-test PRIVATE ../src/host)
add_test(NAME conpty-input COMMAND conpty-input-test)
add_library(acl-probe SHARED fixtures/acl-probe.cpp)
target_compile_options(acl-probe PRIVATE /EHsc)
target_link_libraries(acl-probe PRIVATE advapi32)
if(MSYS_SANDBOX_COMPAT_POWERSHELL)
  add_test(NAME psec.acl COMMAND ${test_powershell}
    -File "${CMAKE_CURRENT_SOURCE_DIR}/acl.ps1" -BinaryDirectory "$<TARGET_FILE_DIR:msys-sandbox-compat>")
  set_tests_properties(psec.acl PROPERTIES RUN_SERIAL TRUE TIMEOUT 60)
  foreach(mode WriteRestricted FullRestricted)
    add_test(NAME token.acl.${mode} COMMAND ${test_powershell}
      -File "${CMAKE_CURRENT_SOURCE_DIR}/acl.ps1" -Environment "${mode}"
      -BinaryDirectory "$<TARGET_FILE_DIR:msys-sandbox-compat>")
    set_tests_properties(token.acl.${mode} PROPERTIES RUN_SERIAL TRUE TIMEOUT 60)
  endforeach()
endif()
