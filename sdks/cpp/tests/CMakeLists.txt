# SPDX-License-Identifier: MIT
find_package(GTest QUIET)
if(NOT GTest_FOUND)
  include(FetchContent)
  FetchContent_Declare(
    googletest
    URL https://github.com/google/googletest/archive/refs/tags/v1.15.2.tar.gz
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE
  )
  set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
  set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
  FetchContent_MakeAvailable(googletest)
endif()

add_executable(toggle_desktop_sdk_tests
  test_client_lifecycle.cpp
  test_identity_switching.cpp
  test_memory_scrub_and_guardrails.cpp
  test_watcher_telemetry.cpp
  test_openfeature_provider.cpp
)
target_link_libraries(toggle_desktop_sdk_tests
  PRIVATE
    toggle::desktop_sdk
    toggle::openfeature_provider
    toggle::desktop_sdk_testing
    GTest::gtest_main
)
if(WIN32)
  target_link_libraries(toggle_desktop_sdk_tests PRIVATE ws2_32)
endif()

include(GoogleTest)
gtest_discover_tests(toggle_desktop_sdk_tests)

if(TOGGLE_WITH_QT)
  add_executable(toggle_qt_integration_tests
    test_qt_integration.cpp
  )
  set_target_properties(toggle_qt_integration_tests PROPERTIES AUTOMOC ON)
  target_link_libraries(toggle_qt_integration_tests
    PRIVATE
      toggle::qt_integration
      GTest::gtest_main
  )
  if(WIN32)
    target_link_libraries(toggle_qt_integration_tests PRIVATE ws2_32)
  endif()
  gtest_discover_tests(toggle_qt_integration_tests)
endif()
