# CMake build for IDE users (CLion, VS Code, Visual Studio). The Makefile is
# the primary build; both compile the same sources with the same warnings.
#
#   cmake -S . -B build-cmake -DCMAKE_BUILD_TYPE=Release
#   cmake --build build-cmake
#   ctest --test-dir build-cmake --output-on-failure
cmake_minimum_required(VERSION 3.14)
project(TrojanScope VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release)
endif()

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  set(TROJANSCOPE_WARNINGS -Wall -Wextra -Wpedantic)
elseif(MSVC)
  set(TROJANSCOPE_WARNINGS /W4)
endif()

file(GLOB TROJANSCOPE_CORE_SOURCES CONFIGURE_DEPENDS src/*.cpp)
list(FILTER TROJANSCOPE_CORE_SOURCES EXCLUDE REGEX ".*/main\\.cpp$")
file(GLOB TROJANSCOPE_TEST_SOURCES CONFIGURE_DEPENDS tests/*.cpp)

# Everything except main() lives in a library shared by the tool and the tests.
add_library(trojanscope_core STATIC ${TROJANSCOPE_CORE_SOURCES})
target_include_directories(trojanscope_core PUBLIC src)
target_compile_options(trojanscope_core PRIVATE ${TROJANSCOPE_WARNINGS})

add_executable(trojanscope src/main.cpp)
target_link_libraries(trojanscope PRIVATE trojanscope_core)
target_compile_options(trojanscope PRIVATE ${TROJANSCOPE_WARNINGS})

add_executable(trojanscope_tests ${TROJANSCOPE_TEST_SOURCES})
target_link_libraries(trojanscope_tests PRIVATE trojanscope_core)
target_compile_options(trojanscope_tests PRIVATE ${TROJANSCOPE_WARNINGS})
target_compile_definitions(trojanscope_tests PRIVATE
  TROJANSCOPE_SAMPLES_DIR="${CMAKE_CURRENT_SOURCE_DIR}/samples")

enable_testing()
add_test(NAME unit_tests COMMAND trojanscope_tests)
add_test(NAME cli_smoke_test
  COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/tests/cli_smoke_test.sh $<TARGET_FILE:trojanscope>)
