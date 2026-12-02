cmake_minimum_required(VERSION 3.16)
if(NOT DEFINED CMAKE_TOOLCHAIN_FILE)
  set(CMAKE_TOOLCHAIN_FILE "$ENV{VITASDK}/share/vita.toolchain.cmake" CACHE PATH "VitaSDK toolchain")
endif()
project(psp2_replay_player C)
include("$ENV{VITASDK}/share/vita.cmake")

find_program(VITA_LIBS_GEN vita-libs-gen REQUIRED)
find_program(MAKE_TOOL NAMES gmake make REQUIRED)
set(STUB_DIR "${CMAKE_CURRENT_BINARY_DIR}/stubs")
# vita-libs-gen names the archive after the module, even with one library.
set(REPLAY_STUB "${STUB_DIR}/libSceGxm_stub.a")
set(HUD_STUB "${STUB_DIR}/libSceRazorHud_stub_weak.a")
add_custom_command(
  OUTPUT "${REPLAY_STUB}" "${HUD_STUB}"
  COMMAND "${VITA_LIBS_GEN}" "${CMAKE_CURRENT_SOURCE_DIR}/replay_imports.yml" "${STUB_DIR}"
  COMMAND "${MAKE_TOOL}" -C "${STUB_DIR}"
  DEPENDS replay_imports.yml
  VERBATIM)
add_custom_target(replay_stubs DEPENDS "${REPLAY_STUB}" "${HUD_STUB}")

add_executable(psp2_replay_player player.c rep_format.c)
add_dependencies(psp2_replay_player replay_stubs)
target_compile_features(psp2_replay_player PRIVATE c_std_11)
target_compile_options(psp2_replay_player PRIVATE -Wall -Wextra)
# vita-elf-create appends SCE module and import tables to the executable segment.
target_link_options(psp2_replay_player PRIVATE -Wl,--defsym=__sce_headroom=0x1000)
target_link_libraries(psp2_replay_player "${REPLAY_STUB}" "${HUD_STUB}"
  SceGxm_stub SceLibKernel_stub SceDeci4pUserp_stub SceSysmodule_stub SceIofilemgr_stub
  ScePower_stub SceRazorCapture_stub_weak)
vita_create_self(psp2_replay_player.self psp2_replay_player UNSAFE)
