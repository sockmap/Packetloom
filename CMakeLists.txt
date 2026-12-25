cmake_minimum_required(VERSION 3.25)
project(Packetloom VERSION 1.0.0 LANGUAGES CXX)

option(PACKETLOOM_ASAN "Build with AddressSanitizer" OFF)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(packetloom_options INTERFACE)
if(MSVC)
  target_compile_options(packetloom_options INTERFACE /W4 /WX /permissive- /utf-8 /sdl /Zc:__cplusplus)
  if(PACKETLOOM_ASAN)
    target_compile_options(packetloom_options INTERFACE /fsanitize=address /Zi)
    target_link_options(packetloom_options INTERFACE /INCREMENTAL:NO /DEBUG)
  endif()
else()
  target_compile_options(packetloom_options INTERFACE -Wall -Wextra -Werror)
  if(PACKETLOOM_ASAN)
    target_compile_options(packetloom_options INTERFACE -fsanitize=address,undefined)
    target_link_options(packetloom_options INTERFACE -fsanitize=address,undefined)
  endif()
endif()

function(packetloom_copy_asan_runtime target)
  if(MSVC AND PACKETLOOM_ASAN)
    get_filename_component(compiler_dir "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET ${target} POST_BUILD
      COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${compiler_dir}/clang_rt.asan_dynamic-x86_64.dll" "$<TARGET_FILE_DIR:${target}>")
  endif()
endfunction()

add_library(packetloom_core STATIC
  src/address.cpp
  src/analysis.cpp
  src/capture.cpp
  src/decode.cpp
  src/detect_beacon.cpp
  src/detect_flood.cpp
  src/detect_scan.cpp
  src/detect_tunnel.cpp
  src/detectors.cpp
  src/dns.cpp
  src/flow.cpp
  src/json_writer.cpp
  src/reassembly.cpp
  src/report.cpp
  src/text.cpp
  src/tls.cpp)
target_include_directories(packetloom_core PUBLIC include)
target_link_libraries(packetloom_core PUBLIC packetloom_options)

add_executable(packetloom cli/main.cpp)
target_link_libraries(packetloom PRIVATE packetloom_core)
packetloom_copy_asan_runtime(packetloom)

add_library(packetloom_synth_core STATIC
  synth/capture_writer.cpp
  synth/packets.cpp
  synth/scenarios.cpp)
target_include_directories(packetloom_synth_core PUBLIC synth)
target_link_libraries(packetloom_synth_core PUBLIC packetloom_core)

add_executable(packetloom-synth synth/main.cpp)
target_link_libraries(packetloom-synth PRIVATE packetloom_synth_core)
packetloom_copy_asan_runtime(packetloom-synth)

enable_testing()
add_executable(packetloom-tests
  tests/json_check.cpp
  tests/main.cpp
  tests/test_capture.cpp
  tests/test_decode.cpp
  tests/test_detectors.cpp
  tests/test_dns.cpp
  tests/test_flow.cpp
  tests/test_fuzz.cpp
  tests/test_reassembly.cpp
  tests/test_report.cpp
  tests/test_tls.cpp)
target_link_libraries(packetloom-tests PRIVATE packetloom_synth_core)
packetloom_copy_asan_runtime(packetloom-tests)

foreach(suite capture decode detect dns flow fuzz reassembly report tls)
  add_test(NAME ${suite} COMMAND packetloom-tests "${suite}/")
  set_tests_properties(${suite} PROPERTIES TIMEOUT 900)
endforeach()
