find_path(GCRYPT_INCLUDE_DIR NAMES gcrypt.h)
find_library(GCRYPT_LIBRARIES NAMES gcrypt libgcrypt)

if(GCRYPT_INCLUDE_DIR)
    file(STRINGS "${GCRYPT_INCLUDE_DIR}/gcrypt.h" _gcrypt_header REGEX "^#define GCRYPT_VERSION ")
    string(REGEX MATCH "[0-9]+\\.[0-9]+\\.[0-9]+" Gcrypt_VERSION "${_gcrypt_header}")
endif()

include(FindPackageHandleStandardArgs)
find_package_handle_standard_args(Gcrypt
    REQUIRED_VARS GCRYPT_INCLUDE_DIR GCRYPT_LIBRARIES
    VERSION_VAR Gcrypt_VERSION)

if(Gcrypt_FOUND AND NOT TARGET Gcrypt::Gcrypt)
    find_package(Threads REQUIRED)
    add_library(Gcrypt::Gcrypt UNKNOWN IMPORTED)
    set_target_properties(Gcrypt::Gcrypt PROPERTIES
        IMPORTED_LOCATION "${GCRYPT_LIBRARIES}"
        INTERFACE_INCLUDE_DIRECTORIES "${GCRYPT_INCLUDE_DIR}"
        INTERFACE_LINK_LIBRARIES Threads::Threads)
    if(GCRYPT_LIBRARIES MATCHES "\\.a$")
        find_library(GCRYPT_ERROR_LIBRARY NAMES gpg-error)
        if(NOT GCRYPT_ERROR_LIBRARY)
            message(FATAL_ERROR "Static libgcrypt requires libgpg-error")
        endif()
        set_property(TARGET Gcrypt::Gcrypt APPEND PROPERTY
            INTERFACE_LINK_LIBRARIES "${GCRYPT_ERROR_LIBRARY}")
    endif()
endif()

mark_as_advanced(GCRYPT_INCLUDE_DIR GCRYPT_LIBRARIES GCRYPT_ERROR_LIBRARY)
