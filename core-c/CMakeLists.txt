cmake_minimum_required(VERSION 3.16)
project(malhoundcore C)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

if(MSVC)
  # /WX: warnings as errors, matching -Werror on GCC/Clang. ASan under
  # MSVC is /fsanitize=address (no UBSan equivalent).
  add_compile_options(
    /W4 /WX
    $<$<CONFIG:Debug>:/fsanitize=address>
  )
else()
  add_compile_options(
    -Wall -Wextra -Wpedantic -Werror
    -fstack-protector-strong
    $<$<CONFIG:Debug>:-fsanitize=address,undefined>
  )
  add_link_options($<$<CONFIG:Debug>:-fsanitize=address,undefined>)
endif()

add_library(malhoundcore SHARED
  src/pe_parse.c
  src/bounds.c


)
target_include_directories(malhoundcore PUBLIC include)
if(NOT WIN32)
  target_link_libraries(malhoundcore PUBLIC m)
endif()

# Tests
enable_testing()
add_executable(test_pe_parse tests/test_pe_parse.c tests/fixtures.c)
target_include_directories(test_pe_parse PRIVATE include)
target_link_libraries(test_pe_parse malhoundcore)
add_test(NAME pe_parse COMMAND test_pe_parse)
