cmake_minimum_required(VERSION 3.16)
project(cotp VERSION "4.3.0" LANGUAGES "C")

# Guard against drift between CMake project version and the COTP_VERSION_STRING macro in cotp.h
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/src/cotp.h" _cotp_hdr_ver REGEX "^#define COTP_VERSION_STRING")
string(REGEX MATCH "\"([0-9]+\\.[0-9]+\\.[0-9]+)\"" _ "${_cotp_hdr_ver}")
if(NOT "${CMAKE_MATCH_1}" STREQUAL "${PROJECT_VERSION}")
    message(FATAL_ERROR "cotp.h COTP_VERSION_STRING (${CMAKE_MATCH_1}) does not match project VERSION (${PROJECT_VERSION}). Update both.")
endif()

set(CMAKE_C_STANDARD 11)

list(PREPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)
include(CheckFunctionExists)

check_function_exists(explicit_bzero HAVE_EXPLICIT_BZERO)

find_package(PkgConfig)

option(BUILD_SHARED_LIBS "Build libcotp as a shared library" ON)
option(BUILD_TESTS "Build base32 and cotp tests" OFF)
set(HMAC_WRAPPER "gcrypt" CACHE STRING "Choose between gcrypt (default), openssl or mbedtls for HMAC computation")
set_property(CACHE HMAC_WRAPPER PROPERTY STRINGS "gcrypt" "openssl" "mbedtls")

if("${HMAC_WRAPPER}" STREQUAL "gcrypt")
    set(HMAC_SOURCE_FILES
            src/utils/whmac_gcrypt.c
    )
    set(HASH_SOURCE_FILES
            src/utils/whash_gcrypt.c
    )
    find_package(Gcrypt 1.8.0 REQUIRED)
    set(HMAC_LIBRARIES Gcrypt::Gcrypt)
    set(COTP_BACKEND_PACKAGE Gcrypt 1.8.0)
    set(COTP_BACKEND_PC libgcrypt)
    set(COTP_PKGCONFIG_LIBS_PRIVATE "-lgcrypt -lgpg-error -pthread")
    set(COTP_PKGCONFIG_EXTRA_LIBS "-pthread")
    message(STATUS "libcotp: HMAC backend set to gcrypt")
elseif("${HMAC_WRAPPER}" STREQUAL "openssl")
    if(CMAKE_VERSION VERSION_LESS 3.18)
        message(FATAL_ERROR "The OpenSSL backend requires CMake 3.18 or newer")
    endif()
    find_package(OpenSSL 3.0.0 REQUIRED COMPONENTS Crypto)
    set(HMAC_SOURCE_FILES
            src/utils/whmac_openssl.c
    )
    set(HASH_SOURCE_FILES
            src/utils/whash_openssl.c
    )
    set(HMAC_LIBRARIES OpenSSL::Crypto)
    set(COTP_BACKEND_PACKAGE OpenSSL 3.0.0 COMPONENTS Crypto)
    set(COTP_BACKEND_PC libcrypto)
    set(COTP_PKGCONFIG_LIBS_PRIVATE "-lcrypto")
    message(STATUS "libcotp: HMAC backend set to openssl")
elseif("${HMAC_WRAPPER}" STREQUAL "mbedtls")
    find_package(MbedTLS REQUIRED)
    set(HMAC_SOURCE_FILES
            src/utils/whmac_mbedtls.c
    )
    set(HASH_SOURCE_FILES
            src/utils/whash_mbedtls.c
    )
    set(HMAC_LIBRARIES MbedTLS::Crypto)
    set(COTP_BACKEND_PACKAGE MbedTLS)
    get_target_property(_crypto_path MbedTLS::Crypto IMPORTED_LOCATION)
    get_filename_component(_crypto_name "${_crypto_path}" NAME_WE)
    string(REGEX REPLACE "^lib" "" COTP_BACKEND_PC "${_crypto_name}")
    set(COTP_PKGCONFIG_LIBS_PRIVATE "-l${COTP_BACKEND_PC}")
    message(STATUS "libcotp: HMAC backend set to mbedtls")
else()
    message(FATAL_ERROR "libcotp: unknown HMAC_WRAPPER '${HMAC_WRAPPER}'. Choose gcrypt, openssl, or mbedtls.")
endif()

set(COTP_HEADERS
        src/cotp.h
)

option(COTP_ENABLE_VALIDATION "Enable helper APIs for OTP validation in a time window" OFF)

set(SOURCE_FILES
        src/otp.c
        src/yaotp.c
        ${HMAC_SOURCE_FILES}
        ${HASH_SOURCE_FILES}
        src/utils/base32.c
        src/utils/secure_zero.c
        src/utils/pct.c
        src/utils/otpauth_uri.c
        src/utils/yaotp_uri.c
        src/ctx.c
        src/strerror.c
)

if (COTP_ENABLE_VALIDATION)
    list(APPEND SOURCE_FILES src/utils/validation.c)
endif()

function(cotp_configure_target target)
    if (HAVE_EXPLICIT_BZERO)
        target_compile_definitions(${target} PRIVATE HAVE_EXPLICIT_BZERO)
    endif()

    if (COTP_ENABLE_VALIDATION)
        target_compile_definitions(${target} PUBLIC COTP_ENABLE_VALIDATION)
    endif()

    target_link_libraries(${target} PRIVATE ${HMAC_LIBRARIES})
    target_include_directories(${target}
            PUBLIC
                $<BUILD_INTERFACE:${cotp_SOURCE_DIR}/src>
                $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)

    if(NOT MSVC)
        target_compile_options(${target} PRIVATE
                -Wall -Wextra -Wformat=2 -Wmissing-format-attribute -fstack-protector-strong -Wundef -Wmissing-format-attribute
                -fdiagnostics-color=always -Wstrict-prototypes -Wunreachable-code -Wchar-subscripts -Wwrite-strings -Wpointer-arith -Wbad-function-cast
                -Wcast-align -Werror=format-security -Werror=implicit-function-declaration -Wno-sign-compare -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3
                -fvisibility=hidden
                $<$<CONFIG:Release>:-O3>)
    endif()

    if(NOT APPLE AND NOT MSVC)
        target_link_options(${target} PRIVATE
                "LINKER:-z,relro,-z,now"
                "LINKER:-z,noexecstack")
    endif()

endfunction()

add_library(cotp ${SOURCE_FILES})
cotp_configure_target(cotp)

set_target_properties(cotp PROPERTIES VERSION ${PROJECT_VERSION} SOVERSION ${PROJECT_VERSION_MAJOR})

if (BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif ()

option(COTP_BUILD_FUZZERS "Build libFuzzer harnesses (requires Clang with -fsanitize=fuzzer)" OFF)
if (COTP_BUILD_FUZZERS)
    add_library(cotp_fuzz STATIC ${SOURCE_FILES})
    cotp_configure_target(cotp_fuzz)
    add_subdirectory(fuzz)
endif ()

set(COTP_LIB_DIR "${CMAKE_INSTALL_LIBDIR}")
set(COTP_INC_DIR "${CMAKE_INSTALL_INCLUDEDIR}")

install(
  TARGETS cotp
  EXPORT cotpTargets
  ARCHIVE DESTINATION ${COTP_LIB_DIR}
  LIBRARY DESTINATION ${COTP_LIB_DIR}
  COMPONENT library
)

install(
  FILES ${COTP_HEADERS}
  DESTINATION ${COTP_INC_DIR}
)

# CMake package config for find_package(COTP CONFIG)
write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/COTPConfigVersion.cmake"
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion
)
if(BUILD_SHARED_LIBS)
    set(COTP_STATIC OFF)
else()
    set(COTP_STATIC ON)
endif()
string(JOIN " " COTP_BACKEND_ARGS ${COTP_BACKEND_PACKAGE})
configure_package_config_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/COTPConfig.cmake.in"
    "${CMAKE_CURRENT_BINARY_DIR}/COTPConfig.cmake"
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/COTP
)
install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/COTPConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/COTPConfigVersion.cmake"
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/COTP
)
install(EXPORT cotpTargets NAMESPACE COTP:: DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/COTP)

install(FILES cmake/FindGcrypt.cmake cmake/FindMbedTLS.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/COTP)

set(COTP_PKGCONFIG_REQUIRES_PRIVATE "")
if(PkgConfig_FOUND)
    pkg_check_modules(COTP_BACKEND_DEP QUIET "${COTP_BACKEND_PC}")
    if(COTP_BACKEND_DEP_FOUND)
        set(COTP_PKGCONFIG_REQUIRES_PRIVATE "${COTP_BACKEND_PC}")
        set(COTP_PKGCONFIG_LIBS_PRIVATE "${COTP_PKGCONFIG_EXTRA_LIBS}")
    endif()
endif()
set(COTP_PKGCONFIG_PREFIX "${CMAKE_INSTALL_PREFIX}")
if(NOT IS_ABSOLUTE "${CMAKE_INSTALL_LIBDIR}")
    file(RELATIVE_PATH _cotp_pc_to_prefix "${CMAKE_INSTALL_FULL_LIBDIR}/pkgconfig"
         "${CMAKE_INSTALL_PREFIX}")
    set(COTP_PKGCONFIG_PREFIX "\${pcfiledir}/${_cotp_pc_to_prefix}")
endif()

set(PKGCONFIG_TARGET_INCLUDES "${CMAKE_INSTALL_INCLUDEDIR}")
if(NOT IS_ABSOLUTE "${CMAKE_INSTALL_INCLUDEDIR}")
    set(PKGCONFIG_TARGET_INCLUDES "\${prefix}/${CMAKE_INSTALL_INCLUDEDIR}")
endif()
set(PKGCONFIG_TARGET_LIBS "${CMAKE_INSTALL_LIBDIR}")
if(NOT IS_ABSOLUTE "${CMAKE_INSTALL_LIBDIR}")
    set(PKGCONFIG_TARGET_LIBS "\${exec_prefix}/${CMAKE_INSTALL_LIBDIR}")
endif()
set(COTP_PKGCONFIG_CFLAGS "")
if(COTP_ENABLE_VALIDATION)
    set(COTP_PKGCONFIG_CFLAGS "-DCOTP_ENABLE_VALIDATION")
endif()
configure_file(cotp.pc.in cotp.pc @ONLY)
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/cotp.pc" DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig)
