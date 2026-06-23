cmake_minimum_required(VERSION 3.20)
project(foxtrot_cpp LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

add_compile_options(-Wall -Wextra)

# The from-scratch ChaCha-Poly1305 AEAD family. Standard library only.
add_library(foxtrot STATIC
  src/chacha.cpp
  src/poly1305.cpp
  src/chacha20poly1305.cpp
  src/stream.cpp
  src/secretstream.cpp
  src/secure_wipe.cpp
)
target_include_directories(foxtrot PUBLIC include)

# The two CLIs: the AEAD tool and the Poly1305 one-time MAC tool.
add_executable(foxtrot_cli src/cli_foxtrot.cpp)
target_link_libraries(foxtrot_cli PRIVATE foxtrot)
target_include_directories(foxtrot_cli PRIVATE src)
set_target_properties(foxtrot_cli PROPERTIES OUTPUT_NAME foxtrot)

add_executable(signet src/cli_signet.cpp)
target_link_libraries(signet PRIVATE foxtrot)
target_include_directories(signet PRIVATE src)

enable_testing()
add_executable(foxtrot_test tests/test.cpp)
target_link_libraries(foxtrot_test PRIVATE foxtrot)
# The secretstream fixtures live at the repo root (../tests/secretstream from the
# cpp/ project dir). Pass the absolute directory so the test reads them regardless of
# the working directory ctest uses.
target_compile_definitions(foxtrot_test PRIVATE
  FOXTROT_SECRETSTREAM_FIXTURES="${CMAKE_CURRENT_SOURCE_DIR}/../tests/secretstream")
add_test(NAME foxtrot_test COMMAND foxtrot_test)
