# SPDX-License-Identifier: MIT
cmake_minimum_required(VERSION 3.20)
project(toggle_cpp_desktop_example LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../../sdks/cpp/CMakeLists.txt")
  set(TOGGLE_BUILD_TESTS OFF CACHE BOOL "" FORCE)
  add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../../sdks/cpp" "${CMAKE_CURRENT_BINARY_DIR}/toggle_cpp_sdk")
else()
  include(FetchContent)
  FetchContent_Declare(
    toggle_desktop_sdk
    GIT_REPOSITORY https://github.com/smlsr/toggle-sdk.git
    GIT_TAG        main
    SOURCE_SUBDIR  sdks/cpp
  )
  set(TOGGLE_BUILD_TESTS OFF CACHE BOOL "" FORCE)
  FetchContent_MakeAvailable(toggle_desktop_sdk)
endif()

add_executable(cpp_desktop_demo main.cpp)
target_link_libraries(cpp_desktop_demo PRIVATE toggle::desktop_sdk toggle::openfeature_provider)
