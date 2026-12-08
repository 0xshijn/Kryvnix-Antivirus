cmake_minimum_required(VERSION 3.24)
project(KryvnixEngine VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Tìm các thư viện được cài đặt thông qua vcpkg
find_package(unofficial-sqlite3 CONFIG REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(nlohmann_json CONFIG REQUIRED)
find_package(unofficial-yara CONFIG REQUIRED)
find_package(unofficial-sodium CONFIG REQUIRED)
find_package(GTest CONFIG REQUIRED)
find_package(Threads REQUIRED)

add_executable(kryvnix_engine
    src/main.cpp
)

target_include_directories(kryvnix_engine PRIVATE include)

if(WIN32)
    target_compile_definitions(kryvnix_engine PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX _UNICODE UNICODE)
endif()

# Link đầy đủ các thư viện vào target kryvnix_engine
target_link_libraries(kryvnix_engine PRIVATE
    Threads::Threads
    unofficial::sqlite3::sqlite3
    OpenSSL::SSL
    OpenSSL::Crypto
    nlohmann_json::nlohmann_json
    unofficial::yara::libyara
    unofficial::sodium::sodium
    GTest::gtest
)
