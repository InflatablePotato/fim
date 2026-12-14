# SPDX-License-Identifier: Apache-2.0
cmake_minimum_required(VERSION 3.21)
project(fim VERSION 0.9.0 DESCRIPTION "File Integrity Monitor" LANGUAGES C)

option(FIM_SANITIZE "Build with AddressSanitizer and UndefinedBehaviorSanitizer (on MSVC only the first)" OFF)
option(FIM_STATIC "Build one self-contained program, for releases" OFF)
option(FIM_FUZZ "Build the fuzz targets with libFuzzer (needs Clang)" OFF)
include(CTest)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

# Before anything is compiled or searched for. macOS has no static system library, so there only
# OpenSSL is static.
if(FIM_STATIC)
  set(OPENSSL_USE_STATIC_LIBS TRUE)
  if(MSVC)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    set(OPENSSL_MSVC_STATIC_RT TRUE)
    add_compile_options(/guard:cf)
    add_link_options(/guard:cf)
  else()
    set(CMAKE_POSITION_INDEPENDENT_CODE ON)
    # The second keeps the path of the build directory out of the program.
    add_compile_options(-fstack-protector-strong "-ffile-prefix-map=${CMAKE_SOURCE_DIR}/=")
    if(APPLE)
      add_link_options(-Wl,-S,-x)
    else()
      add_link_options(-static-pie -s -Wl,-z,relro,-z,now)
    endif()
  endif()
endif()

find_package(OpenSSL 3.0 REQUIRED COMPONENTS Crypto)

# Sanitizers for every target, including the tests and the vendored library.
add_library(fim_sanitizers INTERFACE)
if(FIM_SANITIZE AND MSVC)
  target_compile_options(fim_sanitizers INTERFACE /fsanitize=address)
  target_link_options(fim_sanitizers INTERFACE /INCREMENTAL:NO)
  # AddressSanitizer does not work with the run-time checks that CMake turns on in debug builds.
  string(REGEX REPLACE "/RTC[1csu]+" "" CMAKE_C_FLAGS_DEBUG "${CMAKE_C_FLAGS_DEBUG}")
elseif(FIM_SANITIZE)
  set(sanitizers -fsanitize=address,undefined -fno-sanitize-recover=all)
  target_compile_options(fim_sanitizers INTERFACE ${sanitizers} -fno-omit-frame-pointer)
  target_link_options(fim_sanitizers INTERFACE ${sanitizers})
endif()

# Warnings, for FIM's own code.
add_library(fim_options INTERFACE)
target_link_libraries(fim_options INTERFACE fim_sanitizers)
if(MSVC)
  target_compile_options(fim_options INTERFACE /W4 /WX /utf-8)
else()
  target_compile_options(fim_options INTERFACE -Wall -Wextra -Wpedantic -Wconversion -Werror)
endif()

configure_file(src/version.h.in generated/version.h @ONLY)

if(FIM_FUZZ)
  if(NOT CMAKE_C_COMPILER_ID STREQUAL "Clang")
    message(FATAL_ERROR "FIM_FUZZ needs Clang, because it uses libFuzzer")
  endif()
  # Coverage feedback in every target; only the fuzz targets link libFuzzer itself.
  add_compile_options(-fsanitize=fuzzer-no-link)
  add_link_options(-fsanitize=fuzzer-no-link)
endif()

# Vendored and built without FIM's warning options, but with its sanitizers. Unused parts are off.
add_library(yyjson STATIC third_party/yyjson/yyjson.c)
target_include_directories(yyjson SYSTEM PUBLIC third_party/yyjson)
target_compile_definitions(yyjson PUBLIC
  YYJSON_DISABLE_FILE=1
  YYJSON_DISABLE_INCR_READER=1
  YYJSON_DISABLE_NON_STANDARD=1
  YYJSON_DISABLE_UTILS=1
  YYJSON_READER_DEPTH_LIMIT=16
)
target_link_libraries(yyjson PRIVATE fim_sanitizers)

add_library(utf8proc STATIC third_party/utf8proc/utf8proc.c)
target_include_directories(utf8proc SYSTEM PUBLIC third_party/utf8proc)
target_compile_definitions(utf8proc PUBLIC UTF8PROC_STATIC)
target_link_libraries(utf8proc PRIVATE fim_sanitizers)

# Everything except main.c, so the unit tests can link against it.
add_library(fim_core STATIC
  src/baseline/baseline.c
  src/baseline/compare.c
  src/baseline/findings.c
  src/baseline/json.c
  src/baseline/read.c
  src/baseline/record.c
  src/baseline/signature.c
  src/baseline/write.c
  src/cli/args.c
  src/cli/baseline_file.c
  src/cli/cmd_check_sig.c
  src/cli/cmd_diff.c
  src/cli/cmd_export.c
  src/cli/cmd_hash.c
  src/cli/cmd_info.c
  src/cli/cmd_init.c
  src/cli/cmd_keygen.c
  src/cli/cmd_scan.c
  src/cli/cmd_sign.c
  src/cli/cmd_verify.c
  src/cli/commands.c
  src/cli/output.c
  src/cli/passphrase.c
  src/cli/report_file.c
  src/cli/terminal.c
  src/core/clock.c
  src/core/exclude.c
  src/core/hash_file.c
  src/core/interrupt.c
  src/core/path.c
  src/core/progress.c
  src/core/similar.c
  src/core/status.c
  src/core/walk.c
  src/crypto/base64.c
  src/crypto/digest.c
  src/crypto/init.c
  src/crypto/random.c
  src/crypto/sign.c
  src/reporting/buffer.c
  src/reporting/csv.c
  src/reporting/report.c
  src/reporting/report_read.c
  src/reporting/text.c
  src/verification/checksum_file.c
)
if(WIN32)
  target_sources(fim_core PRIVATE src/fs/fs_win32.c)
  target_link_libraries(fim_core PRIVATE advapi32 ntdll shell32)
else()
  target_sources(fim_core PRIVATE src/fs/fs_posix.c)
endif()
target_include_directories(fim_core PUBLIC src "${CMAKE_CURRENT_BINARY_DIR}/generated")
target_link_libraries(fim_core PUBLIC fim_options PRIVATE OpenSSL::Crypto utf8proc yyjson)

add_executable(fim src/main.c)
target_link_libraries(fim PRIVATE fim_core)
if(FIM_STATIC AND APPLE)
  # The linker signs only the part for Apple silicon. This signature names nobody and needs no
  # certificate, but macOS can then detect damage in both parts.
  add_custom_command(TARGET fim POST_BUILD
    COMMAND codesign --force --sign - $<TARGET_FILE:fim> VERBATIM)
endif()

if(BUILD_TESTING)
  add_subdirectory(tests)
endif()

# Programs built with AddressSanitizer need its DLL, which is next to the compiler and not in PATH.
if(FIM_SANITIZE AND MSVC)
  get_filename_component(compiler_directory "${CMAKE_C_COMPILER}" DIRECTORY)
  file(GLOB asan_runtime "${compiler_directory}/clang_rt.asan_*dynamic-*.dll")
  if(asan_runtime STREQUAL "")
    message(FATAL_ERROR "No AddressSanitizer runtime in ${compiler_directory}. Install the C++ "
                        "AddressSanitizer component of Visual Studio, or set FIM_SANITIZE to OFF.")
  endif()
  set(program_directories $<TARGET_FILE_DIR:fim>)
  if(BUILD_TESTING)
    list(APPEND program_directories $<TARGET_FILE_DIR:walk_probe>)
  endif()
  set(copy_commands)
  foreach(directory IN LISTS program_directories)
    list(APPEND copy_commands COMMAND "${CMAKE_COMMAND}" -E copy_if_different ${asan_runtime}
         "${directory}")
  endforeach()
  add_custom_target(copy_asan_runtime ALL ${copy_commands} VERBATIM)
  add_dependencies(copy_asan_runtime fim) # creates the directories
  if(BUILD_TESTING)
    add_dependencies(copy_asan_runtime walk_probe)
  endif()
endif()
