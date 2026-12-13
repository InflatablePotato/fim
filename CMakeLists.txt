cmake_minimum_required(VERSION 3.21)
project(fim VERSION 0.1.0 DESCRIPTION "File Integrity Monitor" LANGUAGES C)

option(FIM_SANITIZE "Build with AddressSanitizer and UndefinedBehaviorSanitizer (not on MSVC)" OFF)
option(FIM_FUZZ "Build the fuzz targets with libFuzzer (needs Clang)" OFF)
include(CTest)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

find_package(OpenSSL 3.0 REQUIRED COMPONENTS Crypto)

# Warnings and sanitizers, shared by every target including the tests.
add_library(fim_options INTERFACE)
if(MSVC)
  target_compile_options(fim_options INTERFACE /W4 /WX /utf-8)
else()
  target_compile_options(fim_options INTERFACE -Wall -Wextra -Wpedantic -Wconversion -Werror)
  if(FIM_SANITIZE)
    set(fim_sanitizers -fsanitize=address,undefined -fno-sanitize-recover=all)
    target_compile_options(fim_options INTERFACE ${fim_sanitizers} -fno-omit-frame-pointer)
    target_link_options(fim_options INTERFACE ${fim_sanitizers})
  endif()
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
if(FIM_SANITIZE AND NOT MSVC)
  target_compile_options(yyjson PRIVATE ${fim_sanitizers} -fno-omit-frame-pointer)
endif()

# Everything except main.c, so the unit tests can link against it.
add_library(fim_core STATIC
  src/baseline/baseline.c
  src/baseline/compare.c
  src/baseline/read.c
  src/baseline/record.c
  src/baseline/write.c
  src/cli/args.c
  src/cli/baseline_file.c
  src/cli/cmd_hash.c
  src/cli/cmd_info.c
  src/cli/cmd_init.c
  src/cli/cmd_scan.c
  src/cli/commands.c
  src/cli/output.c
  src/core/clock.c
  src/core/exclude.c
  src/core/hash_file.c
  src/core/interrupt.c
  src/core/path.c
  src/core/status.c
  src/core/walk.c
  src/crypto/base64.c
  src/crypto/digest.c
  src/crypto/random.c
)
if(WIN32)
  target_sources(fim_core PRIVATE src/fs/fs_win32.c)
  target_link_libraries(fim_core PRIVATE advapi32 ntdll shell32)
else()
  target_sources(fim_core PRIVATE src/fs/fs_posix.c)
endif()
target_include_directories(fim_core PUBLIC src "${CMAKE_CURRENT_BINARY_DIR}/generated")
target_link_libraries(fim_core PUBLIC fim_options PRIVATE OpenSSL::Crypto yyjson)

add_executable(fim src/main.c)
target_link_libraries(fim PRIVATE fim_core)

if(BUILD_TESTING)
  add_subdirectory(tests)
endif()
