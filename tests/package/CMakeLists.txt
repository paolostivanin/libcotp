cmake_minimum_required(VERSION 3.16)
project(cotp_package_test LANGUAGES C)

find_package(COTP 4.3 CONFIG REQUIRED)
add_executable(cotp_package_test main.c)
target_link_libraries(cotp_package_test PRIVATE COTP::cotp)

enable_testing()
add_test(NAME COTPInstalledPackage COMMAND cotp_package_test)
