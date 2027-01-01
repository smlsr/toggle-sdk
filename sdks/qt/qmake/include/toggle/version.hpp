// SPDX-License-Identifier: MIT
#pragma once

#include <string_view>

// Default pre-stamped version header for standalone qmake (.pro / toggle_qt.pri) builds.
// CMake builds generate a git-hash-stamped version.hpp automatically in the build tree;
// qmake consumers may override this header by setting TOGGLE_VERSION_INCLUDE before including toggle_qt.pri.
namespace toggle {

inline constexpr std::string_view kSdkName = "toggle-cpp";
inline constexpr std::string_view kSdkVersion = "1.0.0.18.794a4ba";
inline constexpr std::string_view kBaseVersion = "1.0.0.18";

[[nodiscard]] inline constexpr std::string_view Version() noexcept {
  return kSdkVersion;
}

}  // namespace toggle
