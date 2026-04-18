#pragma once

#include <cstdint>
#include <memory>
#include <optional>
#include <vector>

#include "virtiofsd/mount_fd.h"
#include "virtiofsd/oslib.h"

namespace virtiofsd {

struct FileHandle {
    MountId mnt_id = 0;
    int handle_type = 0;
    std::vector<uint8_t> handle_bytes;

    // Create from an open fd (uses name_to_handle_at on "")
    static std::optional<FileHandle> from_fd(int fd);
    // Create from dir + name
    static std::optional<FileHandle> from_name_at(int dirfd, const char* path);

    bool operator<(const FileHandle& other) const;
    bool operator==(const FileHandle& other) const;
    bool operator!=(const FileHandle& o) const { return !(*this == o); }
};

struct OpenableFileHandle {
    FileHandle handle;
    std::shared_ptr<MountFd> mount_fd;

    // Open the file handle with given flags
    int open(int flags) const;
};

enum class InodeFileHandlesMode { Never, Prefer, Mandatory };

}  // namespace virtiofsd
