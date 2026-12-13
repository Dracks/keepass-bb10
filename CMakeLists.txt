cmake_minimum_required(VERSION 3.20)
project(KeePassB LANGUAGES C CXX)

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/arm/o.le-v7-g")

include(BB10Qt4)

set(KEEPASSB_SOURCES
    src/applicationui.cpp
    src/compat/qnx_cxx_runtime.cpp
    src/crypto/CryptoManager.cpp
    src/crypto/Rijndael.cpp
    src/crypto/Twofish.cpp
    src/db/PwDatabase.cpp
    src/db/PwEntry.cpp
    src/db/PwGroup.cpp
    src/db/PwUuid.cpp
    src/db/kdbx/Kdbx4Reader.cpp
    src/db/v3/PwDatabaseV3.cpp
    src/db/v3/PwEntryV3.cpp
    src/db/v3/PwGroupV3.cpp
    src/db/v3/PwStreamUtilsV3.cpp
    src/db/v4/PwDatabaseV4.cpp
    src/db/v4/PwDeletedObject.cpp
    src/db/v4/PwEntryV4.cpp
    src/db/v4/PwGroupV4.cpp
    src/db/v4/PwMetaV4.cpp
    src/db/v4/PwStreamUtilsV4.cpp
    src/db/v4/ProgressBoundsV4.cpp
    src/main.cpp
    src/ui/ActiveFrame.cpp
    src/util/PasswordGenerator.cpp
    src/util/ProgressObserver.cpp
    src/util/Settings.cpp
    src/util/TimedClipboard.cpp
    src/util/Util.cpp
)

set(KDBX_C_SOURCES
    src/db/kdbx/kdbx/aescrypt.c
    src/db/kdbx/kdbx/aeskey.c
    src/db/kdbx/kdbx/aes_modes.c
    src/db/kdbx/kdbx/aestab.c
    src/db/kdbx/kdbx/hmac.c
    src/db/kdbx/kdbx/memzero.c
    src/db/kdbx/kdbx/sha2.c
    src/db/kdbx/kdbx/kdbx_arena.c
    src/db/kdbx/kdbx/kdbx_data.c
    src/db/kdbx/kdbx/kdbx_kdf_params.c
    src/db/kdbx/kdbx/kdbx_parser.c
    src/db/kdbx/kdbx/kdbx_protected.c
    src/db/kdbx/kdbx/xml_parser.c
    src/db/kdbx/kdbx_inner_header.c
    src/db/kdbx/kdbx_model_loader.c
    src/db/kdbx/argon2/src/argon2.c
    src/db/kdbx/argon2/src/core.c
    src/db/kdbx/argon2/src/encoding.c
    src/db/kdbx/argon2/src/ref.c
    src/db/kdbx/argon2/src/blake2/blake2b.c
    src/db/kdbx/platform/stubs.c
    src/db/kdbx/platform/kdbx_gzip_zlib.c
)

set(KEEPASSB_MOC_HEADERS
    src/applicationui.hpp
    src/crypto/CryptoManager.h
    src/db/PwDatabase.h
    src/db/PwEntry.h
    src/db/PwGroup.h
    src/db/v3/PwDatabaseV3.h
    src/db/v3/PwEntryV3.h
    src/db/v3/PwGroupV3.h
    src/db/v4/PwDatabaseV4.h
    src/db/v4/PwDeletedObject.h
    src/db/v4/PwEntryV4.h
    src/db/v4/PwGroupV4.h
    src/db/v4/PwMetaV4.h
    src/ui/ActiveFrame.h
    src/util/PasswordGenerator.h
    src/util/Settings.h
    src/util/TimedClipboard.h
)

set(KEEPASSB_INCLUDE_DIRS
    src
    src/crypto
    src/db
    src/db/v3
    src/db/v4
    src/db/kdbx
    src/db/kdbx/kdbx
    src/db/kdbx/platform/include
    src/db/kdbx/argon2/include
    src/db/kdbx/argon2/src
    src/ui
    src/util
)

qt4_wrap_cpp(KEEPASSB_MOC_SOURCES ${KEEPASSB_MOC_HEADERS}
    OPTIONS
        -I${CMAKE_CURRENT_SOURCE_DIR}/src
        -I${CMAKE_CURRENT_SOURCE_DIR}/src/crypto
        -I${CMAKE_CURRENT_SOURCE_DIR}/src/db
        -I${CMAKE_CURRENT_SOURCE_DIR}/src/db/v3
        -I${CMAKE_CURRENT_SOURCE_DIR}/src/db/v4
        -I${CMAKE_CURRENT_SOURCE_DIR}/src/ui
        -I${CMAKE_CURRENT_SOURCE_DIR}/src/util
)

qt4_add_resources(KEEPASSB_QRC_SOURCES assets.qrc)

add_executable(KeePassB
    ${KEEPASSB_SOURCES}
    ${KDBX_C_SOURCES}
    ${KEEPASSB_MOC_SOURCES}
    ${KEEPASSB_QRC_SOURCES}
)

# The CMake target keeps its historical name, but the packaged executable is
# named after the app so the BAR descriptor and build output stay consistent.
set_target_properties(KeePassB PROPERTIES OUTPUT_NAME keepass-berry)

target_include_directories(KeePassB PRIVATE ${KEEPASSB_INCLUDE_DIRS})

# The database layer uses dynamic_cast to distinguish V3/V4 model objects.
target_compile_options(KeePassB PRIVATE -frtti)

target_compile_definitions(KeePassB PRIVATE ARGON2_NO_THREADS)
# bb10-build always configures Debug, which means -O0. On the phone that makes
# key derivation and model loading take minutes (or look like a hang), so keep
# the debug symbols but optimize the whole target.
target_compile_options(KeePassB PRIVATE
    $<$<COMPILE_LANGUAGE:C>:-std=gnu99>
    $<$<CONFIG:Debug>:-O2>
)

# Developer-only on-device probe: opens a KDBX 4 file named by a trigger file.
target_sources(KeePassB PRIVATE $<$<CONFIG:Debug>:src/db/kdbx/Kdbx4SelfTest.cpp>)
target_compile_definitions(KeePassB PRIVATE $<$<CONFIG:Debug>:KEEPASSB_KDBX4_SELFTEST>)

# QtMobility headers include their siblings as <qsensor.h> and
# <qmobilityglobal.h>, so both module directories must be on the include path.
if(DEFINED ENV{QNX_TARGET})
    set(BB10_QT4_INCLUDE "$ENV{QNX_TARGET}/usr/include/qt4")
    target_include_directories(KeePassB PRIVATE
        "${BB10_QT4_INCLUDE}/QtSensors"
        "${BB10_QT4_INCLUDE}/QtMobility"
    )
endif()

target_link_libraries(KeePassB PRIVATE
    bbcascades
    bbcascadespickers
    bbdevice
    bbsystem
    bb
    huapi
    QtSensors
    QtDeclarative
    QtXml
    QtGui
    QtNetwork
    QtCore
    socket
    z
    m
)
