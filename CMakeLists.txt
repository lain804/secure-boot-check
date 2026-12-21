cmake_minimum_required(VERSION 4.5.1)

project("secure-boot-check" LANGUAGES CXX)

add_subdirectory("external/phnt")

add_executable("main-executable" "src/main.cpp")

set_target_properties("main-executable" PROPERTIES
    CXX_STANDARD 23
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
)

target_link_libraries("main-executable" PRIVATE phnt)
