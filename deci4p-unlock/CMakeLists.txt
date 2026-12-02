cmake_minimum_required(VERSION 3.14)

if(NOT DEFINED CMAKE_TOOLCHAIN_FILE)
  if(DEFINED ENV{VITASDK})
    set(CMAKE_TOOLCHAIN_FILE "$ENV{VITASDK}/share/vita.toolchain.cmake" CACHE PATH "toolchain file")
  else()
    message(FATAL_ERROR "Please define VITASDK to point to your SDK path, or set CMAKE_TOOLCHAIN_FILE")
  endif()
endif()

project(deci4p_unlock C)
include("${VITASDK}/share/vita.cmake" REQUIRED)

add_executable(${PROJECT_NAME} src/main.c)
target_compile_options(${PROJECT_NAME} PRIVATE -Wall -Wextra -Werror -O2
  -std=gnu11 -mgeneral-regs-only)
target_link_options(${PROJECT_NAME} PRIVATE -nostdlib -Wl,-q -Wl,-e,module_start)

target_link_libraries(${PROJECT_NAME}
  taihenForKernel_stub
  taihenModuleUtils_stub
  SceSysclibForDriver_stub
  SceIofilemgrForDriver_stub
  SceThreadmgrForDriver_stub
  SceModulemgrForKernel_stub
  SceDebugForDriver_stub
)

vita_create_self(deci4p_unlock.skprx ${PROJECT_NAME}
  UNSAFE CONFIG ${CMAKE_CURRENT_SOURCE_DIR}/exports.yml
)
