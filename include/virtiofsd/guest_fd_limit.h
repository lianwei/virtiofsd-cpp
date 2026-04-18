#pragma once

#include <atomic>
#include <cstdint>
#include <memory>

namespace virtiofsd {

class GuestFdSemaphore;

// RAII wrapper for a guest file descriptor
class GuestFile {
public:
    GuestFile(int fd, std::shared_ptr<GuestFdSemaphore> sem);
    ~GuestFile();
    GuestFile(GuestFile&& other) noexcept;
    GuestFile& operator=(GuestFile&& other) noexcept;
    GuestFile(const GuestFile&) = delete;
    GuestFile& operator=(const GuestFile&) = delete;

    int fd() const { return fd_; }
    int as_raw_fd() const { return fd_; }

private:
    int fd_ = -1;
    std::shared_ptr<GuestFdSemaphore> sem_;
};

class GuestFdSemaphore : public std::enable_shared_from_this<GuestFdSemaphore> {
public:
    explicit GuestFdSemaphore(uint64_t limit);

    // Allocate a guest file. Returns GuestFile on success.
    // Throws system_error(ENFILE) if limit exhausted.
    GuestFile allocate(int fd);

    // Release one slot (called by GuestFile destructor)
    void release();

private:
    uint64_t initial_;
    std::atomic<uint64_t> available_;
    std::atomic<bool> error_logged_;
};

}  // namespace virtiofsd
