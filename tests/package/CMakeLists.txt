# A consumer of the installed package: configure with
#   -DCMAKE_PREFIX_PATH=<where evtxlib was installed>
cmake_minimum_required(VERSION 3.20)
project(evtxlib_consumer CXX)
set(CMAKE_CXX_STANDARD 20)
find_package(evtxlib 0.1 REQUIRED)
add_executable(consumer main.cpp)
target_link_libraries(consumer PRIVATE evtx::evtx)
