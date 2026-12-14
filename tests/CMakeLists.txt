# SPDX-License-Identifier: Apache-2.0
foreach(name args baseline checksum_file compare digest exclude hash_file output path signature similar status terminal)
  add_executable(test_${name} unit/test_${name}.c)
  target_link_libraries(test_${name} PRIVATE fim_core)
  if(MSVC)
    target_compile_definitions(test_${name} PRIVATE _CRT_SECURE_NO_WARNINGS)
  endif()
  add_test(NAME unit.${name} COMMAND test_${name})
  set_tests_properties(unit.${name} PROPERTIES TIMEOUT 60)
endforeach()

# Every fuzz target also runs once on its corpus as an ordinary test, on every platform.
foreach(name baseline checksums reports signature)
  file(GLOB corpus CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/fuzz/corpus/${name}/*")
  add_executable(replay_${name} fuzz/fuzz_${name}.c fuzz/replay.c)
  target_link_libraries(replay_${name} PRIVATE fim_core)
  if(MSVC)
    target_compile_definitions(replay_${name} PRIVATE _CRT_SECURE_NO_WARNINGS)
  endif()
  add_test(NAME fuzz.replay_${name} COMMAND replay_${name} ${corpus})
  set_tests_properties(fuzz.replay_${name} PROPERTIES TIMEOUT 60)

  if(FIM_FUZZ)
    add_executable(fuzz_${name} fuzz/fuzz_${name}.c)
    target_link_libraries(fuzz_${name} PRIVATE fim_core)
    target_link_options(fuzz_${name} PRIVATE -fsanitize=fuzzer)
  endif()
endforeach()

# Lets the integration tests change a tree at exact points of a walk.
add_executable(walk_probe unit/walk_probe.c)
target_link_libraries(walk_probe PRIVATE fim_core)

# The integration tests need Python; failing here is better than silently not running them.
find_package(Python3 3.8 REQUIRED COMPONENTS Interpreter)
set(cli_tests "${CMAKE_CURRENT_SOURCE_DIR}/integration/test_cli.py")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
  "${cli_tests}" "${CMAKE_CURRENT_SOURCE_DIR}/integration/baseline_cases.py"
  "${CMAKE_CURRENT_SOURCE_DIR}/integration/report_cases.py"
  "${CMAKE_CURRENT_SOURCE_DIR}/integration/signing_cases.py")

# Register each case separately, so that CTest reports every skipped case by name.
execute_process(
  COMMAND "${Python3_EXECUTABLE}" "${cli_tests}" --list
  OUTPUT_VARIABLE cases
  RESULT_VARIABLE list_result
  OUTPUT_STRIP_TRAILING_WHITESPACE
)
if(NOT list_result EQUAL 0 OR cases STREQUAL "")
  message(FATAL_ERROR "Could not list the integration tests in ${cli_tests}")
endif()
string(REGEX REPLACE "[\r\n]+" ";" cases "${cases}")
foreach(case IN LISTS cases)
  add_test(
    NAME cli.${case}
    COMMAND "${Python3_EXECUTABLE}" "${cli_tests}"
      --fim $<TARGET_FILE:fim> --probe $<TARGET_FILE:walk_probe> ${case}
  )
  set_tests_properties(cli.${case} PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 900)
endforeach()
