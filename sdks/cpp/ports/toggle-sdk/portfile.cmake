# SPDX-License-Identifier: MIT
vcpkg_from_github(
    OUT_SOURCE_PATH SOURCE_PATH
    REPO smlsr/toggle-sdk
    REF "v${VERSION}"
    SHA512 0
    HEAD_REF main
)

vcpkg_check_features(OUT_FEATURE_OPTIONS FEATURE_OPTIONS
    FEATURES
        qt TOGGLE_WITH_QT
)

vcpkg_cmake_configure(
    SOURCE_PATH "${SOURCE_PATH}/sdks/cpp"
    OPTIONS
        -DTOGGLE_BUILD_TESTS=OFF
        ${FEATURE_OPTIONS}
)

vcpkg_cmake_install()
vcpkg_cmake_config_fixup(PACKAGE_NAME toggle_sdk CONFIG_PATH "lib/cmake/toggle_sdk")
file(REMOVE_RECURSE "${CURRENT_PACKAGES_DIR}/debug/include")
vcpkg_install_copyright(FILE_LIST "${SOURCE_PATH}/sdks/cpp/LICENSE" "${SOURCE_PATH}/sdks/cpp/NOTICE")
