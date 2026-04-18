#include "virtiofsd/guest_fd_limit.h"

#include <cerrno>
#include <cinttypes>
#include <cstdio>
#include <system_error>
#include <unistd.h>

namespace virtiofsd {

// ---------------------------------------------------------------------------
// GuestFile
// ---------------------------------------------------------------------------

GuestFile::GuestFile(int fd, std::shared_ptr<GuestFdSemaphore> sem)
    : fd_(fd), sem_(std::move(sem)) {}

GuestFile::~GuestFile() {
    if (fd_ >= 0) {
        close(fd_);
        if (sem_)
            sem_->release();
    }
}

GuestFile::GuestFile(GuestFile&& other) noexcept
    : fd_(other.fd_), sem_(std::move(other.sem_)) {
    other.fd_ = -1;
}

GuestFile& GuestFile::operator=(GuestFile&& other) noexcept {
    if (this != &other) {
        if (fd_ >= 0) {
            close(fd_);
            if (sem_)
                sem_->release();
        }
        fd_ = other.fd_;
        sem_ = std::move(other.sem_);
        other.fd_ = -1;
    }
    return *this;
}

// ---------------------------------------------------------------------------
// GuestFdSemaphore
// ---------------------------------------------------------------------------

GuestFdSemaphore::GuestFdSemaphore(uint64_t limit)
    : initial_(limit),
      available_(limit),
      error_logged_(false) {}

GuestFile GuestFdSemaphore::allocate(int fd) {
    uint64_t current = available_.load(std::memory_order_relaxed);
    while (true) {
        if (current == 0) {
            bool expected = false;
            if (error_logged_.compare_exchange_strong(expected, true,
                    std::memory_order_relaxed)) {
                fprintf(stderr,
                        "virtiofsd: guest file descriptor limit (%" PRIu64
                        ") exhausted\n",
                        initial_);
            }
            throw std::system_error(ENFILE, std::system_category(),
                                    "guest file descriptor limit exhausted");
        }
        if (available_.compare_exchange_weak(current, current - 1,
                std::memory_order_acq_rel, std::memory_order_relaxed))
            break;
    }
    return GuestFile(fd, shared_from_this());
}

void GuestFdSemaphore::release() {
    available_.fetch_add(1, std::memory_order_release);
}

}  // namespace virtiofsd
