cmake_minimum_required(VERSION 3.20)
project(KeePassB LANGUAGES CXX)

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
    src/main.cpp
    src/ui/ActiveFrame.cpp
    src/util/PasswordGenerator.cpp
    src/util/ProgressObserver.cpp
    src/util/Settings.cpp
    src/util/TimedClipboard.cpp
    src/util/Util.cpp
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
    ${KEEPASSB_MOC_SOURCES}
    ${KEEPASSB_QRC_SOURCES}
)

target_include_directories(KeePassB PRIVATE ${KEEPASSB_INCLUDE_DIRS})

# The database layer uses dynamic_cast to distinguish V3/V4 model objects.
target_compile_options(KeePassB PRIVATE -frtti)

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
