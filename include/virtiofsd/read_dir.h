#pragma once

#include <cstddef>
#include <cstdint>
#include <sys/types.h>

namespace virtiofsd {

// Matches kernel's linux_dirent64 layout
struct LinuxDirent64 {
    ino64_t  d_ino;
    off64_t  d_off;
    uint16_t d_reclen;
    uint8_t  d_type;

    const char* d_name() const {
        return reinterpret_cast<const char*>(this) + offsetof(LinuxDirent64, d_type) + 1;
    }
} __attribute__((packed));

class ReadDir {
public:
    struct Entry {
        ino64_t ino;
        uint64_t offset;
        uint32_t type;
        const char* name;
    };

    // Read from dir fd starting at given offset (lseek + getdents64)
    ReadDir(int dir_fd, off64_t offset, uint8_t* buf, size_t buf_size);

    // Read from current position (no seek)
    static ReadDir no_seek(int dir_fd, uint8_t* buf, size_t buf_size);

    bool next(Entry& entry);
    size_t remaining() const { return end_ - current_; }

private:
    ReadDir(uint8_t* buf, size_t end);
    uint8_t* buf_;
    size_t current_ = 0;
    size_t end_;
};

}  // namespace virtiofsd
