#include "virtiofsd/read_dir.h"

#include <cerrno>
#include <cstring>
#include <sys/syscall.h>
#include <system_error>
#include <unistd.h>

namespace virtiofsd {

namespace {

[[noreturn]] void throw_errno(const char* what) {
    throw std::system_error(errno, std::system_category(), what);
}

long do_getdents64(int fd, uint8_t* buf, size_t buf_size) {
    long nread = syscall(SYS_getdents64, fd, buf, buf_size);
    if (nread < 0)
        throw_errno("getdents64");
    return nread;
}

}  // namespace

ReadDir::ReadDir(uint8_t* buf, size_t end)
    : buf_(buf), current_(0), end_(end) {}

ReadDir::ReadDir(int dir_fd, off64_t offset, uint8_t* buf, size_t buf_size)
    : buf_(buf), current_(0), end_(0) {
    if (lseek(dir_fd, offset, SEEK_SET) == static_cast<off_t>(-1))
        throw_errno("lseek");
    end_ = static_cast<size_t>(do_getdents64(dir_fd, buf, buf_size));
}

ReadDir ReadDir::no_seek(int dir_fd, uint8_t* buf, size_t buf_size) {
    size_t nread = static_cast<size_t>(do_getdents64(dir_fd, buf, buf_size));
    return ReadDir(buf, nread);
}

bool ReadDir::next(Entry& entry) {
    if (current_ >= end_)
        return false;

    auto* d = reinterpret_cast<const LinuxDirent64*>(buf_ + current_);
    entry.ino = d->d_ino;
    entry.offset = static_cast<uint64_t>(d->d_off);
    entry.type = d->d_type;
    entry.name = d->d_name();

    current_ += d->d_reclen;
    return true;
}

}  // namespace virtiofsd
