# SPDX-License-Identifier: MIT
# Match the exact Qt major version and QML capability exported by Toggle::toggle_qt
# so Qt5 and Qt6 are never mixed across sibling directory scopes or installed packages.
set(_toggle_test_qt_major "")
set(_toggle_target_has_qml "")
if(TARGET Toggle::toggle_qt)
  get_target_property(_toggle_test_qt_major Toggle::toggle_qt TOGGLE_QT_MAJOR_VERSION)
  get_target_property(_toggle_target_has_qml Toggle::toggle_qt TOGGLE_QT_HAS_QML)
  if(_toggle_test_qt_major STREQUAL "_toggle_test_qt_major-NOTFOUND")
    set(_toggle_test_qt_major "")
  endif()
  if(_toggle_target_has_qml STREQUAL "_toggle_target_has_qml-NOTFOUND")
    set(_toggle_target_has_qml "")
  endif()
endif()
if(NOT _toggle_test_qt_major)
  if(DEFINED TOGGLE_QT_MAJOR AND TOGGLE_QT_MAJOR)
    set(_toggle_test_qt_major "${TOGGLE_QT_MAJOR}")
  elseif(TARGET Qt6::Core)
    set(_toggle_test_qt_major "6")
  elseif(TARGET Qt5::Core)
    set(_toggle_test_qt_major "5")
  endif()
endif()

set(_toggle_want_qml OFF)
if(_toggle_target_has_qml)
  set(_toggle_want_qml ON)
elseif(_toggle_target_has_qml STREQUAL "" AND TOGGLE_WITH_QML)
  set(_toggle_want_qml ON)
endif()

if(_toggle_test_qt_major STREQUAL "6")
  find_package(Qt6 COMPONENTS Test REQUIRED)
  set(TOGGLE_QT_TEST_LIB Qt6::Test)
  if(_toggle_want_qml)
    find_package(Qt6 COMPONENTS Qml QUIET)
    if(Qt6_FOUND AND Qt6Qml_FOUND)
      set(TOGGLE_QT_TEST_QML_LIB Qt6::Qml)
    endif()
  endif()
elseif(_toggle_test_qt_major STREQUAL "5")
  find_package(Qt5 COMPONENTS Test REQUIRED)
  set(TOGGLE_QT_TEST_LIB Qt5::Test)
  if(_toggle_want_qml)
    # RegisterQmlSingleton requires Qt 5.14+ (Qt 5.12/5.13 stay Widgets/context-property only).
    find_package(Qt5 5.14 COMPONENTS Qml QUIET)
    if(Qt5_FOUND AND Qt5Qml_FOUND)
      set(TOGGLE_QT_TEST_QML_LIB Qt5::Qml)
    endif()
  endif()
else()
  find_package(Qt6 COMPONENTS Test QUIET)
  if(Qt6_FOUND)
    set(TOGGLE_QT_TEST_LIB Qt6::Test)
    if(_toggle_want_qml)
      find_package(Qt6 COMPONENTS Qml QUIET)
      if(Qt6_FOUND AND Qt6Qml_FOUND)
        set(TOGGLE_QT_TEST_QML_LIB Qt6::Qml)
      endif()
    endif()
  else()
    find_package(Qt5 COMPONENTS Test REQUIRED)
    set(TOGGLE_QT_TEST_LIB Qt5::Test)
    if(_toggle_want_qml)
      find_package(Qt5 5.14 COMPONENTS Qml QUIET)
      if(Qt5_FOUND AND Qt5Qml_FOUND)
        set(TOGGLE_QT_TEST_QML_LIB Qt5::Qml)
      endif()
    endif()
  endif()
endif()

set(_toggle_cpp_tests_dir "")
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../../cpp/tests/mock_ofrep_server.hpp")
  set(_toggle_cpp_tests_dir "${CMAKE_CURRENT_SOURCE_DIR}/../../cpp/tests")
elseif(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../vendor/cpp/tests/mock_ofrep_server.hpp")
  set(_toggle_cpp_tests_dir "${CMAKE_CURRENT_SOURCE_DIR}/../vendor/cpp/tests")
endif()

add_executable(toggle_qt_client_qtest
  test_qt_client.cpp
)
set_target_properties(toggle_qt_client_qtest PROPERTIES
  AUTOMOC ON
  CXX_STANDARD_REQUIRED ON
  CXX_EXTENSIONS OFF
)
target_link_libraries(toggle_qt_client_qtest
  PRIVATE
    Toggle::toggle_qt
    toggle::desktop_sdk_testing
    ${TOGGLE_QT_TEST_LIB}
)
if(_toggle_cpp_tests_dir)
  target_include_directories(toggle_qt_client_qtest PRIVATE "${_toggle_cpp_tests_dir}")
endif()
if(TOGGLE_QT_TEST_QML_LIB)
  target_link_libraries(toggle_qt_client_qtest PRIVATE ${TOGGLE_QT_TEST_QML_LIB})
  target_compile_definitions(toggle_qt_client_qtest PRIVATE TOGGLE_QT_TEST_HAS_QML=1)
endif()
if(WIN32)
  target_link_libraries(toggle_qt_client_qtest PRIVATE ws2_32)
endif()

add_test(NAME toggle_qt_client_qtest COMMAND toggle_qt_client_qtest)

add_executable(toggle_qt_zero_disk_probe
  zero_disk_probe.cpp
)
set_target_properties(toggle_qt_zero_disk_probe PROPERTIES
  AUTOMOC ON
  CXX_STANDARD_REQUIRED ON
  CXX_EXTENSIONS OFF
)
target_link_libraries(toggle_qt_zero_disk_probe
  PRIVATE
    Toggle::toggle_qt
)
if(_toggle_cpp_tests_dir)
  target_include_directories(toggle_qt_zero_disk_probe PRIVATE "${_toggle_cpp_tests_dir}")
endif()
if(WIN32)
  target_link_libraries(toggle_qt_zero_disk_probe PRIVATE ws2_32)
endif()

add_test(NAME toggle_qt_zero_disk_probe COMMAND toggle_qt_zero_disk_probe)

if(UNIX AND NOT APPLE)
  find_program(STRACE_EXECUTABLE strace)
  if(STRACE_EXECUTABLE)
    add_test(
      NAME toggle_qt_zero_disk_strace
      COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/check_zero_disk_strace.sh"
              "$<TARGET_FILE:toggle_qt_zero_disk_probe>"
    )
  endif()
endif()
