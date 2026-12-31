# SPDX-License-Identifier: MIT
cmake_minimum_required(VERSION 3.20)
project(toggle_qt_desktop_example LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_AUTOMOC ON)

find_package(Qt6 COMPONENTS Widgets QUIET)
if(Qt6_FOUND)
  set(TOGGLE_EXAMPLE_QT_WIDGETS Qt6::Widgets)
else()
  find_package(Qt5 COMPONENTS Widgets REQUIRED)
  set(TOGGLE_EXAMPLE_QT_WIDGETS Qt5::Widgets)
endif()

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../../sdks/qt/CMakeLists.txt")
  set(TOGGLE_QT_BUILD_TESTS OFF CACHE BOOL "" FORCE)
  add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../../sdks/qt" "${CMAKE_CURRENT_BINARY_DIR}/toggle_qt_sdk")
else()
  find_package(toggle_sdk REQUIRED)
endif()

add_executable(toggle_qt_desktop_example
  main.cpp
  MainWindow.hpp
  MainWindow.cpp
)

target_link_libraries(toggle_qt_desktop_example
  PRIVATE
    Toggle::toggle_qt
    ${TOGGLE_EXAMPLE_QT_WIDGETS}
)
