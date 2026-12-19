cmake_minimum_required(VERSION 3.10)

project(pcap-editor VERSION 0.1 LANGUAGES C CXX)

set(CMAKE_AUTOUIC ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

set(CPACK_PACKAGE_CONTACT "toni@impl.cc")
set(CPACK_DEBIAN_PACKAGE_NAME "pcap-editor")
set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)

include(ExternalProject)
include(CPack)

find_package(QT NAMES Qt6 REQUIRED COMPONENTS Core Widgets)
find_package(Qt${QT_VERSION_MAJOR} REQUIRED COMPONENTS Core Widgets)
find_library(PCAP_LIBRARY NAMES pcap wpcap)
find_package(Threads REQUIRED)

# nDPId (embedded with NO_MAIN) and the libnDPI it ships as a submodule.
set(NDPID_DIR ${CMAKE_SOURCE_DIR}/nDPId)
set(NDPI_PREFIX ${CMAKE_BINARY_DIR}/libnDPI)
if(NOT EXISTS "${NDPID_DIR}/libnDPI/autogen.sh")
    find_package(Git REQUIRED)
    message(STATUS "Initializing submodules including nDPId/libnDPI")
    execute_process(COMMAND ${GIT_EXECUTABLE} submodule update --init
                    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
                    RESULT_VARIABLE git_rc)
    if(git_rc EQUAL 0)
        execute_process(COMMAND ${GIT_EXECUTABLE} submodule update --init libnDPI
                        WORKING_DIRECTORY ${NDPID_DIR}
                        RESULT_VARIABLE git_rc)
    endif()
    if(NOT git_rc EQUAL 0 OR NOT EXISTS "${NDPID_DIR}/libnDPI/autogen.sh")
        message(FATAL_ERROR "Could not initialize the libnDPI submodule in ${NDPID_DIR}/libnDPI.")
    endif()
endif()
execute_process(COMMAND git -C ${NDPID_DIR} describe --tags --always
                OUTPUT_VARIABLE NDPID_VERSION OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
if(NDPID_VERSION STREQUAL "")
    set(NDPID_VERSION "unknown")
endif()
message(STATUS "Embedded nDPId version: ${NDPID_VERSION}")
# Clone instead of copying: libnDPI derives its API version from the git history.
# The download command only changes with the submodule commit, so later builds skip
# download, configure, build and install unless the commit changed.
execute_process(COMMAND git -C ${NDPID_DIR}/libnDPI rev-parse HEAD
                OUTPUT_VARIABLE NDPI_COMMIT OUTPUT_STRIP_TRAILING_WHITESPACE)
set(NDPI_SRC ${CMAKE_BINARY_DIR}/libnDPI-src)
ExternalProject_Add(libnDPI
    DOWNLOAD_COMMAND sh -c "test -d '${NDPI_SRC}/.git' || git clone -q --no-checkout '${NDPID_DIR}/libnDPI' '${NDPI_SRC}' && git -C '${NDPI_SRC}' checkout -q --detach ${NDPI_COMMIT}"
    UPDATE_COMMAND ""
    SOURCE_DIR ${NDPI_SRC}
    BUILD_IN_SOURCE 1
    CONFIGURE_COMMAND ./autogen.sh && ./configure --prefix=/ --disable-shared --enable-static
                      --with-only-libndpi --disable-plugin-support "CFLAGS=-fPIC -O2 -Wno-unused-function"
    BUILD_COMMAND make -j4
    INSTALL_COMMAND make install DESTDIR=${NDPI_PREFIX}
    BUILD_BYPRODUCTS ${NDPI_PREFIX}/lib/libndpi.a
)

set_property(SOURCE qhexedit2_init.cpp PROPERTY SKIP_AUTOGEN ON)

set(BUILD_SHARED_LIBS CACHE INTERNAL OFF FORCE)
set(PCAPPP_BUILD_COVERAGE CACHE INTERNAL OFF FORCE)
set(PCAPPP_BUILD_EXAMPLES CACHE INTERNAL OFF FORCE)
set(PCAPPP_BUILD_TESTS CACHE INTERNAL OFF FORCE)
set(PCAPPP_INSTALL CACHE INTERNAL ON FORCE)
add_subdirectory(PcapPlusPlus)

option(ENABLE_SANITIZER "Enable ASAN/LSAN/UBSAN." OFF)
if(ENABLE_SANITIZER)
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fsanitize=address -fsanitize=undefined -fno-sanitize=alignment -fsanitize=enum -fsanitize=leak")
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -fsanitize=address -fsanitize=undefined -fno-sanitize=alignment -fsanitize=enum -fsanitize=leak")
endif()

option(ENABLE_THREAD_SANITIZER "Enable TSAN." OFF)
if(ENABLE_THREAD_SANITIZER)
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fsanitize=thread")
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -fsanitize=thread")
endif()

if (ENABLE_SANITIZER AND ENABLE_THREAD_SANITIZER)
    message(FATAL_ERROR "ENABLE_SANITIZER and ENABLE_THREAD_SANITIZER must not be enabled at the same time!")
endif()

set(PROJECT_SOURCES
        main.cpp

        mainwindow.cpp
        mainwindow.h
        mainwindow.ui

        bytewindow.cpp
        bytewindow.h
        bytewindow.ui

        pcapplusplus.cpp
        pcapplusplus.h

        packetstablewidget.cpp
        packetstablewidget.h

        ndpidrunner.cpp
        ndpidrunner.h
        ndpid_embed.c
        ndpid_embed.h

        jsonviewer.cpp
        jsonviewer.h

        qhexedit2/src/chunks.cpp
        qhexedit2/src/chunks.h
        qhexedit2/src/color_manager.cpp
        qhexedit2/src/color_manager.h
        qhexedit2/src/commands.cpp
        qhexedit2/src/commands.h
        qhexedit2/src/qhexedit.cpp
        qhexedit2/src/qhexedit.h
)

if(${QT_VERSION_MAJOR} GREATER_EQUAL 6)
    qt_add_executable(pcap-editor
        MANUAL_FINALIZATION
        ${PROJECT_SOURCES}
    )
    qt_import_plugins(pcap-editor INCLUDE qhexedit2)
else()
    qt_add_plugin(qhexedit2
                  STATIC
                  qhexedit2/src/chunks.cpp
                  qhexedit2/src/chunks.h
                  qhexedit2/src/color_manager.cpp
                  qhexedit2/src/color_manager.h
                  qhexedit2/src/commands.cpp
                  qhexedit2/src/commands.h
                  qhexedit2/src/qhexedit.cpp
                  qhexedit2/src/qhexedit.h
                  qhexedit2/designer/QHexEditPlugin.cpp
                  qhexedit2/designer/QHexEditPlugin.h
    )

    if(ANDROID)
        add_library(pcap-editor SHARED
            ${PROJECT_SOURCES}
        )
    else()
        add_executable(pcap-editor
            ${PROJECT_SOURCES}
        )
    endif()
endif()

target_include_directories(pcap-editor PRIVATE ${PcapPlusPlus_SOURCE_DIR}/Packet++/header
                                               ${PcapPlusPlus_SOURCE_DIR}/Pcap++/header
                                               ${PcapPlusPlus_SOURCE_DIR}/Common++/header
                                               ${CMAKE_SOURCE_DIR})
set_source_files_properties(ndpid_embed.c PROPERTIES
    OBJECT_DEPENDS "${NDPID_DIR}/nDPId.c;${NDPID_DIR}/utils.c;${NDPID_DIR}/nio.c"
    COMPILE_OPTIONS "-pthread;-Wno-unused-function;-Wno-unused-parameter"
    COMPILE_DEFINITIONS "_GNU_SOURCE=1;JSMN_STATIC=1;JSMN_STRICT=1;JSMN_PARENT_LINKS=1;LIBNDPI_STATIC=1;PKG_VERSION=\"${NDPID_VERSION}\";GIT_VERSION=\"${NDPID_VERSION}\"")
set_source_files_properties(ndpid_embed.c PROPERTIES INCLUDE_DIRECTORIES
    "${NDPID_DIR};${NDPID_DIR}/dependencies;${NDPID_DIR}/dependencies/jsmn;${NDPID_DIR}/dependencies/uthash/src;${NDPI_PREFIX}/include/ndpi")
add_dependencies(pcap-editor libnDPI)

target_link_libraries(pcap-editor PRIVATE ${NDPI_PREFIX}/lib/libndpi.a
                                          Threads::Threads
                                          m Qt${QT_VERSION_MAJOR}::Widgets
                                          Pcap++
                                          ${PCAP_LIBRARY})

set_target_properties(pcap-editor PROPERTIES
    MACOSX_BUNDLE_GUI_IDENTIFIER my.example.com
    MACOSX_BUNDLE_BUNDLE_VERSION ${PROJECT_VERSION}
    MACOSX_BUNDLE_SHORT_VERSION_STRING ${PROJECT_VERSION_MAJOR}.${PROJECT_VERSION_MINOR}
    MACOSX_BUNDLE TRUE
    WIN32_EXECUTABLE TRUE
)

install(TARGETS pcap-editor
    BUNDLE DESTINATION .
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})

if(QT_VERSION_MAJOR EQUAL 6)
    qt_finalize_executable(pcap-editor)
endif()

message(STATUS "QT_DIR: ${QT_DIR}")
