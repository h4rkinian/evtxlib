cmake_minimum_required(VERSION 3.20)
project(evtxlib VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(EVTXLIB_BUILD_TOOLS "Build the command line tools" ON)
option(EVTXLIB_BUILD_EXAMPLES "Build the examples" ON)
option(EVTXLIB_WARNINGS_AS_ERRORS "Treat warnings as errors" OFF)
option(EVTXLIB_BUILD_TESTS "Build the tests and validation programs" ON)

set(EVTX_SOURCES
    src/crc32.cpp
    src/strings.cpp
    src/mapped_file.cpp
    src/file.cpp
    src/chunk.cpp
    src/carve.cpp
    src/integrity.cpp
    src/filter.cpp
    src/csv.cpp
    src/evt.cpp
    src/pe.cpp
    src/registry.cpp
    src/unicode.cpp
    src/value.cpp
    src/binxml.cpp
    src/json.cpp
    src/messages.cpp
    src/wevt.cpp
    src/xml.cpp
    src/system.cpp
    src/parallel.cpp
    src/writer.cpp
    src/where.cpp
    src/xpath.cpp
)

add_library(evtx ${EVTX_SOURCES})
add_library(evtx::evtx ALIAS evtx)
set_target_properties(evtx PROPERTIES EXPORT_NAME evtx)

find_package(Threads REQUIRED)
target_link_libraries(evtx PUBLIC Threads::Threads)

target_include_directories(evtx PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)

if(MSVC)
    target_compile_options(evtx PRIVATE /W4 /permissive- /utf-8 /Zc:__cplusplus)
    target_compile_definitions(evtx PRIVATE _CRT_SECURE_NO_WARNINGS)
    if(EVTXLIB_WARNINGS_AS_ERRORS)
        target_compile_options(evtx PRIVATE /WX)
    endif()
else()
    target_compile_options(evtx PRIVATE -Wall -Wextra -Wpedantic)
    if(EVTXLIB_WARNINGS_AS_ERRORS)
        target_compile_options(evtx PRIVATE -Werror)
    endif()
endif()

# Executables, all built with the same warning settings as the library.
set(EVTX_EXECUTABLES)
if(EVTXLIB_BUILD_TOOLS)
    list(APPEND EVTX_EXECUTABLES tools/evtxinfo.cpp tools/evtxdump.cpp)
endif()
if(EVTXLIB_BUILD_EXAMPLES)
    list(APPEND EVTX_EXECUTABLES examples/list_logons.cpp)
endif()
if(EVTXLIB_BUILD_TESTS AND WIN32)
    # Validate the portable resource reader and the hive reader against Windows.
    list(APPEND EVTX_EXECUTABLES tests/pe_check.cpp tests/hive_check.cpp)
endif()
if(EVTXLIB_BUILD_TESTS)
    # Unit tests on files built byte by byte (tests/unit/builder.hpp).
    add_executable(unit_tests tests/unit/main.cpp tests/unit/test_core.cpp tests/unit/test_file.cpp
                              tests/unit/test_formats.cpp tests/unit/test_writer.cpp
                              tests/unit/test_query.cpp)
    if(MSVC)
        # The byte builders fill vectors with int literals: bytes(512, 0).
        target_compile_options(unit_tests PRIVATE /wd4244)
    endif()
    foreach(t unit_tests)
        target_link_libraries(${t} PRIVATE evtx)
        if(MSVC)
            target_compile_options(${t} PRIVATE /W4 /utf-8 /Zc:__cplusplus)
            target_compile_definitions(${t} PRIVATE _CRT_SECURE_NO_WARNINGS)
            if(EVTXLIB_WARNINGS_AS_ERRORS)
                target_compile_options(${t} PRIVATE /WX)
            endif()
        else()
            target_compile_options(${t} PRIVATE -Wall -Wextra)
        endif()
    endforeach()
endif()

foreach(source IN LISTS EVTX_EXECUTABLES)
    get_filename_component(name "${source}" NAME_WE)
    add_executable(${name} ${source})
    target_link_libraries(${name} PRIVATE evtx)
    if(MSVC)
        target_compile_options(${name} PRIVATE /W4 /utf-8 /Zc:__cplusplus)
        target_compile_definitions(${name} PRIVATE _CRT_SECURE_NO_WARNINGS)
        if(EVTXLIB_WARNINGS_AS_ERRORS)
            target_compile_options(${name} PRIVATE /WX)
        endif()
    else()
        target_compile_options(${name} PRIVATE -Wall -Wextra)
        if(EVTXLIB_WARNINGS_AS_ERRORS)
            target_compile_options(${name} PRIVATE -Werror)
        endif()
    endif()
endforeach()

# ---------------------------------------------------------------- fuzzing
# MSVC ships libFuzzer and AddressSanitizer with the "C++ AddressSanitizer"
# component. The library sources are compiled into each target rather than
# linked from libevtx, so every object is instrumented -- mixing instrumented
# and uninstrumented code under ASan produces false reports.
option(EVTXLIB_FUZZ "Build libFuzzer targets (MSVC, needs the ASan component)" OFF)

if(EVTXLIB_FUZZ)
    if(NOT MSVC)
        message(FATAL_ERROR "EVTXLIB_FUZZ is wired for MSVC only")
    endif()
    foreach(target fuzz_chunk fuzz_file fuzz_wevt fuzz_carve fuzz_integrity fuzz_evt fuzz_pe fuzz_registry)
        add_executable(${target} fuzz/${target}.cpp ${EVTX_SOURCES})
        target_include_directories(${target} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
        set_target_properties(${target} PROPERTIES MSVC_RUNTIME_LIBRARY "MultiThreadedDLL")
        target_compile_options(${target} PRIVATE
            /fsanitize=fuzzer /fsanitize=address
            /Zi /Od /EHsc /utf-8 /Zc:__cplusplus)
        # Do NOT define _DISABLE_VECTOR_ANNOTATION / _DISABLE_STRING_ANNOTATION
        # here. The libFuzzer runtime MSVC ships is built with the STL
        # container annotations enabled, and disabling them in these
        # translation units makes ASan report a container-overflow inside
        # libFuzzer's own std::string handling before the first unit even runs.
        target_compile_definitions(${target} PRIVATE _CRT_SECURE_NO_WARNINGS)
        target_link_options(${target} PRIVATE /INCREMENTAL:NO /DEBUG)

        # MSVC links ASan dynamically and ships the runtime next to cl.exe
        # rather than anywhere on PATH, so the target exits with 0xC0000135
        # when launched directly. The DLL is also version-locked to the
        # toolchain that compiled the target -- a mismatched one aborts
        # silently -- so copy the one belonging to this exact compiler.
        get_filename_component(EVTX_CL_DIR "${CMAKE_CXX_COMPILER}" DIRECTORY)
        set(EVTX_ASAN_DLL "${EVTX_CL_DIR}/clang_rt.asan_dynamic-x86_64.dll")
        if(EXISTS "${EVTX_ASAN_DLL}")
            add_custom_command(TARGET ${target} POST_BUILD
                COMMAND ${CMAKE_COMMAND} -E copy_if_different
                        "${EVTX_ASAN_DLL}" "$<TARGET_FILE_DIR:${target}>"
                COMMENT "Staging the ASan runtime next to ${target}")
        else()
            message(WARNING
                "ASan runtime not found at ${EVTX_ASAN_DLL}. Install the "
                "\"C++ AddressSanitizer\" component for this toolchain, or the "
                "fuzz targets will not start.")
        endif()
    endforeach()
endif()

# ---------------------------------------------------------------- tests
if(EVTXLIB_BUILD_TESTS)
    enable_testing()
    add_test(NAME unit COMMAND unit_tests)
    if(WIN32)
        # Against this machine's own providers and registry; slow (about a
        # minute) and machine-dependent: `ctest -LE validation` skips them.
        add_test(NAME pe_check COMMAND pe_check)
        add_test(NAME hive_check COMMAND hive_check)
        set_tests_properties(pe_check hive_check PROPERTIES LABELS validation)
    endif()
endif()

# ---------------------------------------------------------------- install
include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

install(TARGETS evtx EXPORT evtxlibTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(DIRECTORY include/evtx DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(EXPORT evtxlibTargets NAMESPACE evtx:: DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/evtxlib)
configure_package_config_file(cmake/evtxlibConfig.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/evtxlibConfig.cmake
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/evtxlib)
write_basic_package_version_file(${CMAKE_CURRENT_BINARY_DIR}/evtxlibConfigVersion.cmake
    VERSION ${PROJECT_VERSION} COMPATIBILITY SameMinorVersion)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/evtxlibConfig.cmake ${CMAKE_CURRENT_BINARY_DIR}/evtxlibConfigVersion.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/evtxlib)
if(EVTXLIB_BUILD_TOOLS)
    install(TARGETS evtxdump evtxinfo RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()
