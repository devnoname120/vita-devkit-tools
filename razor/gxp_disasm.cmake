# Pass this file as CMAKE_PROJECT_TOP_LEVEL_INCLUDES when configuring Vita3K.
function(add_razor_gxp_disassembler)
    add_executable(gxp_disasm "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/gxp_disasm.cpp")
    target_link_libraries(gxp_disasm PRIVATE shader)
    target_include_directories(gxp_disasm SYSTEM PRIVATE ${Boost_INCLUDE_DIRS})
endfunction()

cmake_language(DEFER CALL add_razor_gxp_disassembler)
