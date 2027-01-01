# SPDX-License-Identifier: MIT
cmake_minimum_required(VERSION 3.20)

# Read 4-component base version from root VERSION when inside monorepo, or fall back to stamped release version.
set(TOGGLE_BASE_VERSION "1.0.0.20")
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../../VERSION")
  file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/../../VERSION" _toggle_ver_lines LIMIT_COUNT 1)
  if(_toggle_ver_lines)
    string(STRIP "${_toggle_ver_lines}" TOGGLE_BASE_VERSION)
  endif()
endif()
set(TOGGLE_GIT_HASH "ff21ffd" CACHE STRING "7-char lowercase git short SHA for 5-component Toggle version")
if(TOGGLE_GIT_HASH STREQUAL "0000000")
  find_package(Git QUIET)
  if(Git_FOUND)
    execute_process(
      COMMAND "${GIT_EXECUTABLE}" rev-parse HEAD
      WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
      OUTPUT_VARIABLE _git_sha
      OUTPUT_STRIP_TRAILING_WHITESPACE
      ERROR_QUIET
    )
    if(_git_sha MATCHES "^[0-9a-fA-F]+$")
      string(LENGTH "${_git_sha}" _git_sha_len)
      if(_git_sha_len GREATER_EQUAL 7)
        string(SUBSTRING "${_git_sha}" 0 7 _git_sha7)
        string(TOLOWER "${_git_sha7}" TOGGLE_GIT_HASH)
      endif()
    endif()
  endif()
endif()
set(TOGGLE_SDK_VERSION "${TOGGLE_BASE_VERSION}.${TOGGLE_GIT_HASH}" CACHE STRING "5-component Toggle SDK version")

string(REGEX MATCH "^[0-9]+\\.[0-9]+\\.[0-9]+" _cmake_project_ver "${TOGGLE_BASE_VERSION}")
if(NOT _cmake_project_ver)
  set(_cmake_project_ver "1.0.0")
endif()

project(toggle_desktop_sdk
  VERSION ${_cmake_project_ver}
  DESCRIPTION "Toggle C++17/C++20 Zero-Trust Desktop Feature Flag SDK (100% In-Memory)"
  LANGUAGES CXX
)

option(TOGGLE_BUILD_TESTS "Build GoogleTest unit & integration suite for Toggle C++ Desktop SDK" ON)
option(TOGGLE_ENABLE_DEFAULT_HTTP "Enable built-in WinHTTP (Windows) / libcurl (macOS/Linux) transport" ON)
option(TOGGLE_WITH_QT "Enable opt-in Qt integration target (Toggle::toggle_qt / toggle::qt_integration)" OFF)
option(TOGGLE_WITH_QML "Enable optional Qt QML singleton registration helpers when Qt Qml is found" ON)
option(TOGGLE_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" OFF)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

# Resolve nlohmann_json (system package first, FetchContent fallback).
find_package(nlohmann_json 3.10.0 QUIET)
if(NOT nlohmann_json_FOUND)
  include(FetchContent)
  FetchContent_Declare(
    nlohmann_json
    URL https://github.com/nlohmann/json/releases/download/v3.11.3/json.tar.xz
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE
  )
  set(JSON_BuildTests OFF CACHE INTERNAL "")
  FetchContent_MakeAvailable(nlohmann_json)
endif()

# Generate stamped version header.
configure_file(
  "${CMAKE_CURRENT_SOURCE_DIR}/include/toggle/version.hpp.in"
  "${CMAKE_CURRENT_BINARY_DIR}/generated/include/toggle/version.hpp"
  @ONLY
)

set(TOGGLE_SDK_SOURCES
  src/client.cpp
  src/ofrep_protocol.cpp
  src/otel_metrics.cpp
  src/sanitize.cpp
  src/secure_string.cpp
  src/snapshot.cpp
  src/watcher.cpp
)

set(TOGGLE_PRIVATE_LIBS "")
set(TOGGLE_COMPILE_DEFS "")

if(TOGGLE_ENABLE_DEFAULT_HTTP)
  if(WIN32)
    list(APPEND TOGGLE_SDK_SOURCES src/transport_winhttp.cpp)
    list(APPEND TOGGLE_PRIVATE_LIBS winhttp crypt32 bcrypt)
    list(APPEND TOGGLE_COMPILE_DEFS TOGGLE_HAS_WINHTTP=1)
  else()
    find_package(CURL REQUIRED)
    list(APPEND TOGGLE_SDK_SOURCES src/transport_curl.cpp)
    list(APPEND TOGGLE_PRIVATE_LIBS CURL::libcurl)
    list(APPEND TOGGLE_COMPILE_DEFS TOGGLE_HAS_CURL=1)
  endif()
endif()

add_library(toggle_desktop_sdk ${TOGGLE_SDK_SOURCES})
add_library(toggle::desktop_sdk ALIAS toggle_desktop_sdk)
add_library(Toggle::toggle_cpp ALIAS toggle_desktop_sdk)

target_compile_features(toggle_desktop_sdk PUBLIC cxx_std_17)
set_target_properties(toggle_desktop_sdk PROPERTIES
  EXPORT_NAME desktop_sdk
  CXX_STANDARD_REQUIRED ON
  CXX_EXTENSIONS OFF
  POSITION_INDEPENDENT_CODE ON
)

target_include_directories(toggle_desktop_sdk
  PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}/generated/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)

find_package(Threads REQUIRED)
target_link_libraries(toggle_desktop_sdk
  PUBLIC
    nlohmann_json::nlohmann_json
    Threads::Threads
  PRIVATE
    ${TOGGLE_PRIVATE_LIBS}
)

if(TOGGLE_COMPILE_DEFS)
  target_compile_definitions(toggle_desktop_sdk PRIVATE ${TOGGLE_COMPILE_DEFS})
endif()

if(MSVC)
  target_compile_options(toggle_desktop_sdk PRIVATE /W4 /permissive-)
  if(TOGGLE_WARNINGS_AS_ERRORS)
    target_compile_options(toggle_desktop_sdk PRIVATE /WX)
  endif()
else()
  target_compile_options(toggle_desktop_sdk PRIVATE -Wall -Wextra -Wpedantic)
  if(TOGGLE_WARNINGS_AS_ERRORS)
    target_compile_options(toggle_desktop_sdk PRIVATE -Werror)
  endif()
endif()

# Header-only OpenFeature C++ Provider adapter target.
add_library(toggle_openfeature_provider INTERFACE)
add_library(toggle::openfeature_provider ALIAS toggle_openfeature_provider)
set_target_properties(toggle_openfeature_provider PROPERTIES EXPORT_NAME openfeature_provider)
target_link_libraries(toggle_openfeature_provider INTERFACE toggle_desktop_sdk)

# Header-only deterministic mock client target for consumer GoogleTest suites.
add_library(toggle_desktop_sdk_testing INTERFACE)
add_library(toggle::desktop_sdk_testing ALIAS toggle_desktop_sdk_testing)
set_target_properties(toggle_desktop_sdk_testing PROPERTIES EXPORT_NAME desktop_sdk_testing)
target_link_libraries(toggle_desktop_sdk_testing INTERFACE toggle_desktop_sdk)

# Opt-in Qt integration target (OFF by default — zero Qt dependency for non-Qt apps).
set(TOGGLE_QT_MAJOR 6)
set(TOGGLE_QT_HAS_QML OFF)
if(TOGGLE_WITH_QT)
  find_package(Qt6 COMPONENTS Core Network QUIET)
  if(Qt6_FOUND)
    set(TOGGLE_QT_MAJOR 6)
    set(TOGGLE_QT_LIBS Qt6::Core Qt6::Network)
    if(TOGGLE_WITH_QML)
      find_package(Qt6 COMPONENTS Qml QUIET)
      if(Qt6Qml_FOUND)
        set(TOGGLE_QT_HAS_QML ON)
        set(TOGGLE_QT_QML_LIB Qt6::Qml)
      endif()
    endif()
  else()
    find_package(Qt5 COMPONENTS Core Network REQUIRED)
    set(TOGGLE_QT_MAJOR 5)
    set(TOGGLE_QT_LIBS Qt5::Core Qt5::Network)
    if(TOGGLE_WITH_QML)
      find_package(Qt5 COMPONENTS Qml QUIET)
      if(Qt5Qml_FOUND)
        set(TOGGLE_QT_HAS_QML ON)
        set(TOGGLE_QT_QML_LIB Qt5::Qml)
      endif()
    endif()
  endif()

  add_library(toggle_qt_integration STATIC
    src/qt_integration.cpp
    src/qt_client.cpp
    include/toggle/qt_integration.hpp
    include/toggle/qt_client.hpp
  )
  add_library(toggle::qt_integration ALIAS toggle_qt_integration)
  add_library(Toggle::toggle_qt ALIAS toggle_qt_integration)
  set_target_properties(toggle_qt_integration PROPERTIES
    EXPORT_NAME qt_integration
    AUTOMOC ON
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
    POSITION_INDEPENDENT_CODE ON
    TOGGLE_QT_MAJOR_VERSION "${TOGGLE_QT_MAJOR}"
    TOGGLE_QT_HAS_QML "${TOGGLE_QT_HAS_QML}"
  )
  set_property(TARGET toggle_qt_integration APPEND PROPERTY
    EXPORT_PROPERTIES "TOGGLE_QT_MAJOR_VERSION;TOGGLE_QT_HAS_QML"
  )
  target_compile_features(toggle_qt_integration PUBLIC cxx_std_17)
  target_link_libraries(toggle_qt_integration
    PUBLIC
      toggle_desktop_sdk
      ${TOGGLE_QT_LIBS}
  )
  if(TOGGLE_QT_HAS_QML)
    target_link_libraries(toggle_qt_integration PRIVATE ${TOGGLE_QT_QML_LIB})
    target_compile_definitions(toggle_qt_integration PRIVATE TOGGLE_QT_HAS_QML=1)
  endif()
  if(MSVC)
    target_compile_options(toggle_qt_integration PRIVATE /W4 /permissive-)
    if(TOGGLE_WARNINGS_AS_ERRORS)
      target_compile_options(toggle_qt_integration PRIVATE /WX)
    endif()
  else()
    target_compile_options(toggle_qt_integration PRIVATE -Wall -Wextra -Wpedantic)
    if(TOGGLE_WARNINGS_AS_ERRORS)
      target_compile_options(toggle_qt_integration PRIVATE -Werror)
    endif()
  endif()
endif()

# Install & package config export (enabled automatically when nlohmann_json is provided by a
# system/vcpkg/Conan package; skipped when nlohmann_json is fetched inline via FetchContent
# because CMake forbids exporting targets with non-imported FetchContent link dependencies).
if(nlohmann_json_FOUND)
  set(_toggle_default_install ON)
else()
  set(_toggle_default_install OFF)
endif()
option(TOGGLE_ENABLE_INSTALL "Install Toggle C++ SDK headers, libraries, and CMake package config" ${_toggle_default_install})

if(TOGGLE_ENABLE_INSTALL)
  set(_toggle_export_targets
    toggle_desktop_sdk
    toggle_openfeature_provider
    toggle_desktop_sdk_testing
  )
  if(TOGGLE_WITH_QT)
    list(APPEND _toggle_export_targets toggle_qt_integration)
  endif()

  install(TARGETS ${_toggle_export_targets}
    EXPORT toggle_sdkTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
  )
  install(DIRECTORY include/toggle
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
    FILES_MATCHING PATTERN "*.hpp"
  )
  install(FILES "${CMAKE_CURRENT_BINARY_DIR}/generated/include/toggle/version.hpp"
    DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/toggle"
  )
  install(EXPORT toggle_sdkTargets
    NAMESPACE toggle::
    DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/toggle_sdk"
  )

  configure_package_config_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/toggle_sdkConfig.cmake.in"
    "${CMAKE_CURRENT_BINARY_DIR}/toggle_sdkConfig.cmake"
    INSTALL_DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/toggle_sdk"
  )
  write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/toggle_sdkConfigVersion.cmake"
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion
  )
  install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/toggle_sdkConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/toggle_sdkConfigVersion.cmake"
    DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/toggle_sdk"
  )
endif()

if(TOGGLE_BUILD_TESTS)
  enable_testing()
  add_subdirectory(tests)
endif()
