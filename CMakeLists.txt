cmake_minimum_required(VERSION 3.21)
project(fim VERSION 0.1.0 DESCRIPTION "File Integrity Monitor" LANGUAGES C)

option(FIM_SANITIZE "Build with AddressSanitizer and UndefinedBehaviorSanitizer (not on MSVC)" OFF)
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

# Everything except main.c, so the unit tests can link against it.
add_library(fim_core STATIC
  src/cli/args.c
  src/cli/cmd_hash.c
  src/cli/commands.c
  src/cli/output.c
  src/core/exclude.c
  src/core/hash_file.c
  src/core/path.c
  src/core/status.c
  src/core/walk.c
  src/crypto/base64.c
  src/crypto/digest.c
)
if(WIN32)
  target_sources(fim_core PRIVATE src/fs/fs_win32.c)
  target_link_libraries(fim_core PRIVATE advapi32 ntdll shell32)
else()
  target_sources(fim_core PRIVATE src/fs/fs_posix.c)
endif()
target_include_directories(fim_core PUBLIC src "${CMAKE_CURRENT_BINARY_DIR}/generated")
target_link_libraries(fim_core PUBLIC fim_options PRIVATE OpenSSL::Crypto)

add_executable(fim src/main.c)
target_link_libraries(fim PRIVATE fim_core)

if(BUILD_TESTING)
  add_subdirectory(tests)
endif()
