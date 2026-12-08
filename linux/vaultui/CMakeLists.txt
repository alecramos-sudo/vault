cmake_minimum_required(VERSION 3.21)
project(vaultui LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

find_package(Qt6 6.5 REQUIRED COMPONENTS Core Gui Network Qml Quick QuickControls2 DBus Test)

# Everything but main.cpp, shared by the app and the tests, so each source
# compiles once and a new file in src/ needs no line here.
file(GLOB vaultui_sources CONFIGURE_DEPENDS src/*.cpp src/*.h)
list(REMOVE_ITEM vaultui_sources ${CMAKE_SOURCE_DIR}/src/main.cpp)
add_library(vaultui_core STATIC ${vaultui_sources})
target_include_directories(vaultui_core PUBLIC src)
target_link_libraries(vaultui_core PUBLIC
  Qt6::Core Qt6::Gui Qt6::Network Qt6::Qml Qt6::Quick Qt6::QuickControls2 Qt6::DBus)
target_compile_options(vaultui_core PUBLIC -Wall -Wextra)

add_executable(vaultui src/main.cpp src/resources.qrc)
target_link_libraries(vaultui PRIVATE vaultui_core)

# The tests load the real Main.qml, so they carry the resources too.
enable_testing()
add_executable(vaultui_tests tests/vaultui_tests.cpp src/resources.qrc)
target_link_libraries(vaultui_tests PRIVATE vaultui_core Qt6::Test)
target_compile_definitions(vaultui_tests PRIVATE VAULTUI_APP_BIN="$<TARGET_FILE:vaultui>")
add_dependencies(vaultui_tests vaultui)
add_test(NAME vaultui_tests COMMAND vaultui_tests)
set_tests_properties(vaultui_tests PROPERTIES ENVIRONMENT QT_QPA_PLATFORM=offscreen)

# Optional integration test against a real vault CLI binary built from this
# repository. Registered only when VAULT_BIN is provided at configure time and
# points to an existing executable file.
set(VAULT_BIN "$ENV{VAULT_BIN}" CACHE FILEPATH "Path to the vault CLI binary built from this repo")
if(NOT "${VAULT_BIN}" STREQUAL "")
  if(NOT EXISTS "${VAULT_BIN}" OR IS_DIRECTORY "${VAULT_BIN}")
    message(FATAL_ERROR "VAULT_BIN does not point to an existing file: ${VAULT_BIN}")
  endif()
  if(UNIX)
    execute_process(COMMAND test -x "${VAULT_BIN}" RESULT_VARIABLE _vault_bin_exec)
    if(NOT _vault_bin_exec EQUAL 0)
      message(FATAL_ERROR "VAULT_BIN is not executable: ${VAULT_BIN}")
    endif()
  endif()
  add_executable(vaultui_cli_tests tests/vaultui_cli_tests.cpp)
  target_link_libraries(vaultui_cli_tests PRIVATE vaultui_core Qt6::Test)
  add_test(NAME vaultui_cli_tests COMMAND vaultui_cli_tests)
  set_tests_properties(vaultui_cli_tests PROPERTIES
    ENVIRONMENT "QT_QPA_PLATFORM=offscreen;VAULT_BIN=${VAULT_BIN}")
endif()

# Optional test-only offscreen UI capture against the real vault CLI.
# Registered only when VAULTUI_CAPTURE_DIR is set (alongside VAULT_BIN).
set(VAULTUI_CAPTURE_DIR "$ENV{VAULTUI_CAPTURE_DIR}" CACHE PATH "Directory for offscreen capture frames")
if(VAULT_BIN AND EXISTS "${VAULT_BIN}" AND NOT "${VAULTUI_CAPTURE_DIR}" STREQUAL "")
  add_executable(vaultui_capture_test tests/vaultui_capture_test.cpp src/resources.qrc)
  target_link_libraries(vaultui_capture_test PRIVATE vaultui_core Qt6::Test)
  add_test(NAME vaultui_capture_test COMMAND vaultui_capture_test)
  set_tests_properties(vaultui_capture_test PROPERTIES
    ENVIRONMENT "QT_QPA_PLATFORM=offscreen;VAULT_BIN=${VAULT_BIN};VAULTUI_CAPTURE_DIR=${VAULTUI_CAPTURE_DIR}")
endif()

# `cmake --install build --prefix ~/.local` puts the app in the launcher
# before it is packaged; a package installs the same files under /usr.
include(GNUInstallDirs)
install(TARGETS vaultui RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(FILES share/vaultui.desktop DESTINATION ${CMAKE_INSTALL_DATADIR}/applications)
install(FILES share/vaultui.svg DESTINATION ${CMAKE_INSTALL_DATADIR}/icons/hicolor/scalable/apps)
install(FILES LICENSE DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/vaultui)
