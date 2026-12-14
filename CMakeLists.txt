cmake_minimum_required(VERSION 3.16)

# Guard against double-inclusion when used as submodule
if(TARGET micro_ogg_demuxer)
    return()
endif()

project(micro_ogg_demuxer VERSION 1.2.3 LANGUAGES CXX)

add_library(micro_ogg_demuxer STATIC
    src/ogg_demuxer.cpp
)

target_include_directories(micro_ogg_demuxer
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
)

target_compile_features(micro_ogg_demuxer PRIVATE cxx_std_11)

# Strict warnings are on for this repo's own builds and off when a parent
# project vendors the library with add_subdirectory(). A consumer such as an
# ESP-IDF component compiles everything with a bare -Werror, so any lint flag
# added here would turn the consumer's headers (plain -I, not -isystem) into
# hard errors. Parents can opt in with -DMICRO_OGG_DEMUXER_STRICT_WARNINGS=ON.
# CMAKE_SOURCE_DIR comparison instead of PROJECT_IS_TOP_LEVEL (CMake 3.21+).
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
    set(_micro_ogg_demuxer_is_top_level ON)
else()
    set(_micro_ogg_demuxer_is_top_level OFF)
endif()
option(MICRO_OGG_DEMUXER_STRICT_WARNINGS
    "Build micro_ogg_demuxer with its strict warning set"
    ${_micro_ogg_demuxer_is_top_level})
option(ENABLE_WERROR "Treat warnings as errors (only with MICRO_OGG_DEMUXER_STRICT_WARNINGS)" OFF)

if(MICRO_OGG_DEMUXER_STRICT_WARNINGS)
    target_compile_options(micro_ogg_demuxer PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        -Wshadow
        -Wconversion
        -Wsign-conversion
        -Wdouble-promotion
        -Wformat=2
        -Wimplicit-fallthrough
        # Any function not declared in a header must be static; keeps
        # -Wunused-function able to see dead internal functions. Clang and GCC
        # spell the C++ variant of this check differently.
        $<$<CXX_COMPILER_ID:Clang,AppleClang>:-Wmissing-prototypes>
        $<$<CXX_COMPILER_ID:GNU>:-Wmissing-declarations>
        # Require static_cast/reinterpret_cast over C-style casts
        -Wold-style-cast
        $<$<BOOL:${ENABLE_WERROR}>:-Werror>
    )
endif()
