cmake_minimum_required(VERSION 4.5.1)

project("secure-boot-check" LANGUAGES CXX)

add_subdirectory("external/phnt")

add_executable("main-executable" "src/main.cpp")

target_link_libraries("main-executable" PRIVATE phnt)
