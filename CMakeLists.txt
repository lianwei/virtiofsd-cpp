cmake_minimum_required(VERSION 3.20)
project(virtiofsd-cpp
    VERSION 0.6.0
    DESCRIPTION "virtio-fs device daemon (C++ reimplementation)"
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Compiler warnings
add_compile_options(
    -Wall -Wextra -Wpedantic
    -Wno-unused-parameter
    -Wno-missing-field-initializers
)

# Required packages
find_package(Threads REQUIRED)

# Required packages via pkg-config
find_package(PkgConfig REQUIRED)
pkg_check_modules(CAPNG REQUIRED libcap-ng)
pkg_check_modules(SECCOMP REQUIRED libseccomp)

# Library: virtiofsd core
add_library(virtiofsd_lib STATIC
    src/oslib.cpp
    src/read_dir.cpp
    src/limits.cpp
    src/util.cpp
    src/guest_fd_limit.cpp
    src/mount_fd.cpp
    src/file_handle.cpp
    src/inode_store.cpp
    src/credentials.cpp
    src/xattr_map.cpp
    src/id_map.cpp
    src/soft_idmap.cpp
    src/descriptor_utils.cpp
    src/fuse_server.cpp
    src/passthrough_fs.cpp
    src/device_state.cpp
    src/read_only.cpp
    src/sandbox.cpp
    src/seccomp.cpp
    src/migration.cpp
    src/vhost_user.cpp
)

target_include_directories(virtiofsd_lib PUBLIC
    ${CMAKE_SOURCE_DIR}/include
    ${CAPNG_INCLUDE_DIRS}
    ${SECCOMP_INCLUDE_DIRS}
)

target_link_libraries(virtiofsd_lib PUBLIC
    ${CAPNG_LIBRARIES}
    ${SECCOMP_LIBRARIES}
    Threads::Threads
)

target_compile_definitions(virtiofsd_lib PUBLIC
    _GNU_SOURCE
    _FILE_OFFSET_BITS=64
)

# Executable
add_executable(virtiofsd src/main.cpp)
target_link_libraries(virtiofsd PRIVATE virtiofsd_lib)
target_compile_definitions(virtiofsd PRIVATE
    VIRTIOFSD_VERSION="${PROJECT_VERSION}"
)

# Install
install(TARGETS virtiofsd RUNTIME DESTINATION bin)
