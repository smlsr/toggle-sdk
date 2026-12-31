# SPDX-License-Identifier: MIT
cmake_minimum_required(VERSION 3.20)

# Read 4-component base version from root VERSION when inside monorepo, or fall back to stamped release version.
set(TOGGLE_QT_BASE_VERSION "1.0.0.12")
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../../VERSION")
  file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/../../VERSION" _toggle_qt_ver_lines LIMIT_COUNT 1)
  if(_toggle_qt_ver_lines)
    string(STRIP "${_toggle_qt_ver_lines}" TOGGLE_QT_BASE_VERSION)
  endif()
endif()

string(REGEX MATCH "^[0-9]+\\.[0-9]+\\.[0-9]+" _toggle_qt_project_ver "${TOGGLE_QT_BASE_VERSION}")
if(NOT _toggle_qt_project_ver)
  set(_toggle_qt_project_ver "1.0.0")
endif()

project(toggle_qt_sdk
  VERSION ${_toggle_qt_project_ver}
  DESCRIPTION "Toggle Qt 6 / Qt 5 Zero-Trust Desktop Feature Flag SDK (100% In-Memory)"
  LANGUAGES CXX
)

set(_toggle_qt_is_top_level OFF)
if(CMAKE_CURRENT_SOURCE_DIR STREQUAL CMAKE_SOURCE_DIR)
  set(_toggle_qt_is_top_level ON)
endif()

option(TOGGLE_QT_BUILD_TESTS "Build QTest, QML, and strace zero-disk tests for Toggle::toggle_qt" ${_toggle_qt_is_top_level})
option(TOGGLE_QT_BUILD_CPP_TESTS "Also build underlying C++ GoogleTest suite when adding sdks/cpp" OFF)
option(TOGGLE_WITH_QML "Enable optional Qt QML singleton registration helper when Qt Qml is found" ON)
option(TOGGLE_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" OFF)

# Resolve the underlying Toggle C++17 + Qt target from monorepo, tarball vendor copy, or installed package.
if(NOT TARGET Toggle::toggle_qt)
  set(_toggle_cpp_dir "")
  if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../cpp/CMakeLists.txt")
    set(_toggle_cpp_dir "${CMAKE_CURRENT_SOURCE_DIR}/../cpp")
  elseif(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/vendor/cpp/CMakeLists.txt")
    set(_toggle_cpp_dir "${CMAKE_CURRENT_SOURCE_DIR}/vendor/cpp")
  endif()

  if(_toggle_cpp_dir)
    set(TOGGLE_WITH_QT ON CACHE BOOL "Enable Toggle::toggle_qt target" FORCE)
    set(TOGGLE_BUILD_TESTS ${TOGGLE_QT_BUILD_CPP_TESTS} CACHE BOOL "" FORCE)
    add_subdirectory("${_toggle_cpp_dir}" "${CMAKE_CURRENT_BINARY_DIR}/toggle_cpp_sdk")
  else()
    find_package(toggle_sdk REQUIRED)
  endif()
endif()

if(TARGET toggle_qt_integration)
  target_include_directories(toggle_qt_integration
    PUBLIC
      $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
  )
endif()

if(TOGGLE_QT_BUILD_TESTS)
  enable_testing()
  add_subdirectory(tests)
endif()
