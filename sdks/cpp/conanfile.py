# SPDX-License-Identifier: MIT
from conan import ConanFile
from conan.tools.cmake import CMake, CMakeDeps, CMakeToolchain, cmake_layout


class ToggleDesktopSdkConan(ConanFile):
    name = "toggle-desktop-sdk"
    version = "1.0.20"
    license = "MIT"
    url = "https://github.com/smlsr/toggle-sdk"
    homepage = "https://github.com/smlsr/toggle-sdk"
    description = "Toggle C++17/C++20 Zero-Trust Desktop Feature Flag SDK (100% In-Memory)"
    topics = ("feature-flags", "openfeature", "ofrep", "toggle", "desktop")
    settings = "os", "compiler", "build_type", "arch"
    options = {
        "shared": [True, False],
        "fPIC": [True, False],
        "with_default_http": [True, False],
        "with_qt": [True, False],
    }
    default_options = {
        "shared": False,
        "fPIC": True,
        "with_default_http": True,
        "with_qt": False,
    }
    exports_sources = (
        "CMakeLists.txt",
        "LICENSE",
        "NOTICE",
        "cmake/*",
        "include/*",
        "src/*",
    )

    def config_options(self):
        if self.settings.os == "Windows":
            self.options.rm_safe("fPIC")

    def requirements(self):
        self.requires("nlohmann_json/3.11.3")
        if self.options.with_default_http and self.settings.os != "Windows":
            self.requires("libcurl/8.10.1")

    def layout(self):
        cmake_layout(self)

    def generate(self):
        tc = CMakeToolchain(self)
        tc.variables["TOGGLE_BUILD_TESTS"] = False
        tc.variables["TOGGLE_ENABLE_DEFAULT_HTTP"] = bool(self.options.with_default_http)
        tc.variables["TOGGLE_WITH_QT"] = bool(self.options.with_qt)
        tc.generate()
        deps = CMakeDeps(self)
        deps.generate()

    def build(self):
        cmake = CMake(self)
        cmake.configure()
        cmake.build()

    def package(self):
        cmake = CMake(self)
        cmake.install()

    def package_info(self):
        self.cpp_info.set_property("cmake_file_name", "toggle_sdk")
        self.cpp_info.set_property("cmake_target_name", "toggle::desktop_sdk")
        self.cpp_info.libs = ["toggle_desktop_sdk"]
        if self.settings.os == "Windows" and self.options.with_default_http:
            self.cpp_info.system_libs = ["winhttp", "crypt32", "bcrypt"]
        elif self.settings.os in ("Linux", "FreeBSD"):
            self.cpp_info.system_libs = ["pthread"]
