# ============================================================================
# netproto - the Internet protocol stack in C++17, one demo per protocol
# ============================================================================
cmake_minimum_required(VERSION 3.16)
project(netproto VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release)
endif()

option(NETPROTO_WERROR "Treat warnings as errors" OFF)
option(NETPROTO_SANITIZE "Build with AddressSanitizer and UBSan" OFF)

find_package(Threads REQUIRED)

add_library(netproto_warnings INTERFACE)
target_compile_options(netproto_warnings INTERFACE -Wall -Wextra -Wpedantic -Wshadow)
if(NETPROTO_WERROR)
  target_compile_options(netproto_warnings INTERFACE -Werror)
  if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    # GCC 12+ reports false positives from these two flow-sensitive checks when it
    # inlines std::map / std::vector growth at -O2 (GCC bugs 105705, 106297). They
    # stay visible as warnings but do not fail the build.
    target_compile_options(netproto_warnings INTERFACE
      -Wno-error=stringop-overflow -Wno-error=free-nonheap-object)
  endif()
endif()
if(NETPROTO_SANITIZE)
  target_compile_options(netproto_warnings INTERFACE -fsanitize=address,undefined -fno-omit-frame-pointer)
  target_compile_definitions(netproto_warnings INTERFACE _GLIBCXX_ASSERTIONS)
  target_link_options(netproto_warnings INTERFACE -fsanitize=address,undefined)
endif()

# ---- core ------------------------------------------------------------------
file(GLOB CORE_SOURCES CONFIGURE_DEPENDS ${CMAKE_SOURCE_DIR}/src/core/*.cpp)
add_library(netproto_core STATIC ${CORE_SOURCES})
target_include_directories(netproto_core PUBLIC ${CMAKE_SOURCE_DIR}/include)
target_link_libraries(netproto_core PUBLIC netproto_warnings Threads::Threads)

# ---- protocol modules: each depends only on core ----------------------------
set(NETPROTO_MODULES mac link network routing transport app)
foreach(m IN LISTS NETPROTO_MODULES)
  file(GLOB ${m}_SOURCES CONFIGURE_DEPENDS ${CMAKE_SOURCE_DIR}/src/${m}/*.cpp)
  add_library(netproto_${m} STATIC ${${m}_SOURCES})
  target_link_libraries(netproto_${m} PUBLIC netproto_core)
endforeach()

# ---- the CLI -----------------------------------------------------------------
add_executable(netproto src/main.cpp)
foreach(m IN LISTS NETPROTO_MODULES)
  target_link_libraries(netproto PRIVATE netproto_${m})
endforeach()

# ---- tests -------------------------------------------------------------------
enable_testing()
foreach(t IN ITEMS core ${NETPROTO_MODULES})
  if(EXISTS ${CMAKE_SOURCE_DIR}/tests/test_${t}.cpp)
    add_executable(test_${t} tests/test_${t}.cpp)
    target_include_directories(test_${t} PRIVATE ${CMAKE_SOURCE_DIR}/tests)
    if(t STREQUAL "core")
      target_link_libraries(test_${t} PRIVATE netproto_core)
    else()
      target_link_libraries(test_${t} PRIVATE netproto_${t})
    endif()
    add_test(NAME ${t} COMMAND test_${t})
    set_tests_properties(${t} PROPERTIES LABELS unit TIMEOUT 120)
  endif()
endforeach()

if(EXISTS ${CMAKE_SOURCE_DIR}/scripts/run_all_demos.sh)
  add_test(NAME demos COMMAND bash ${CMAKE_SOURCE_DIR}/scripts/run_all_demos.sh $<TARGET_FILE:netproto>)
  set_tests_properties(demos PROPERTIES LABELS demo TIMEOUT 600)
endif()
