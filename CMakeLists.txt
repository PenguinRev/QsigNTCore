cmake_minimum_required(VERSION 3.16)
project(qsigntcore VERSION 1.1.0 LANGUAGES CXX)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "" FORCE)
endif()
set(CMAKE_CXX_FLAGS_RELEASE "-O2")

option(QSIGNTCORE_BUILD_SHARED "Build qsigntcore as a shared library" OFF)
option(QSIGNTCORE_BUILD_TESTS "Build qsigntcore tests" ON)

if(QSIGNTCORE_BUILD_SHARED)
    add_library(qsigntcore SHARED src/qsigntcore.cpp)
    target_compile_definitions(qsigntcore PRIVATE QSIGNTCORE_BUILD_DLL)
    if(WIN32)
        target_compile_definitions(qsigntcore INTERFACE QSIGNTCORE_USE_DLL)
    endif()
    set_target_properties(qsigntcore PROPERTIES
        VERSION ${PROJECT_VERSION}
        SOVERSION ${PROJECT_VERSION_MAJOR})
    if(WIN32 AND CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        target_link_options(qsigntcore PRIVATE -static -static-libgcc -static-libstdc++)
    endif()
else()
    add_library(qsigntcore STATIC src/qsigntcore.cpp)
endif()

# 供 add_subdirectory / git submodule 场景使用
add_library(qsignt::core ALIAS qsigntcore)

set_target_properties(qsigntcore PROPERTIES POSITION_INDEPENDENT_CODE ON)

target_include_directories(qsigntcore PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>)
target_include_directories(qsigntcore PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)

target_compile_features(qsigntcore PRIVATE cxx_std_17)
target_compile_definitions(qsigntcore PRIVATE QSIGNTCORE_VERSION_STRING="${PROJECT_VERSION}")

if(WIN32)
    target_compile_definitions(qsigntcore PRIVATE _WIN32_WINNT=0x0A00 NOMINMAX)
endif()

find_package(Threads REQUIRED)
target_link_libraries(qsigntcore PUBLIC ${CMAKE_DL_LIBS} Threads::Threads)

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(qsigntcore PRIVATE -Wall -Wextra -Wno-unused-parameter)
endif()

if(QSIGNTCORE_BUILD_TESTS)
    enable_language(C)
    enable_testing()
    add_executable(qsigntcore_abi_smoke tests/abi_smoke.c)
    target_link_libraries(qsigntcore_abi_smoke PRIVATE qsigntcore)
    add_test(NAME qsigntcore_abi_smoke COMMAND qsigntcore_abi_smoke)
endif()

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

install(TARGETS qsigntcore EXPORT qsigntcoreTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(DIRECTORY include/qsigntcore DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
    FILES_MATCHING PATTERN "*.h" PATTERN "*.hpp")

configure_package_config_file(cmake/qsigntcoreConfig.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/qsigntcoreConfig.cmake
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/qsigntcore)
write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/qsigntcoreConfigVersion.cmake
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion)

install(EXPORT qsigntcoreTargets NAMESPACE qsignt::
    FILE qsigntcoreTargets.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/qsigntcore)
install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/qsigntcoreConfig.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/qsigntcoreConfigVersion.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/qsigntcore)
