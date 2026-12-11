find_path(MBEDTLS_INCLUDE_DIR NAMES mbedtls/version.h mbedtls/build_info.h
    HINTS ${MBEDTLS_INCLUDE_DIRS})

if(MBEDTLS_INCLUDE_DIR)
    if(EXISTS "${MBEDTLS_INCLUDE_DIR}/mbedtls/build_info.h")
        set(_mbedtls_version_header build_info.h)
    else()
        set(_mbedtls_version_header version.h)
    endif()
    file(STRINGS "${MBEDTLS_INCLUDE_DIR}/mbedtls/${_mbedtls_version_header}"
        _mbedtls_version_line REGEX "^#define MBEDTLS_VERSION_STRING ")
    string(REGEX MATCH "[0-9]+\\.[0-9]+\\.[0-9]+" MbedTLS_VERSION "${_mbedtls_version_line}")
endif()

if(MbedTLS_VERSION VERSION_GREATER_EQUAL 4)
    find_library(TFPSACRYPTO_LIBRARY NAMES tfpsacrypto)
    set(_mbedtls_crypto "${TFPSACRYPTO_LIBRARY}")
endif()
if(NOT _mbedtls_crypto)
    find_library(MBEDCRYPTO_LIBRARY NAMES mbedcrypto)
    set(_mbedtls_crypto "${MBEDCRYPTO_LIBRARY}")
endif()

include(FindPackageHandleStandardArgs)
find_package_handle_standard_args(MbedTLS
    REQUIRED_VARS MBEDTLS_INCLUDE_DIR _mbedtls_crypto VERSION_VAR MbedTLS_VERSION)

if(MbedTLS_FOUND AND NOT TARGET MbedTLS::Crypto)
    add_library(MbedTLS::Crypto UNKNOWN IMPORTED)
    set_target_properties(MbedTLS::Crypto PROPERTIES
        IMPORTED_LOCATION "${_mbedtls_crypto}"
        INTERFACE_INCLUDE_DIRECTORIES "${MBEDTLS_INCLUDE_DIR}")
endif()

mark_as_advanced(MBEDTLS_INCLUDE_DIR MBEDCRYPTO_LIBRARY TFPSACRYPTO_LIBRARY)
