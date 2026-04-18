#include "virtiofsd/descriptor_utils.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <limits>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

namespace virtiofsd {

// ---------------------------------------------------------------------------
// VolatileSlice
// ---------------------------------------------------------------------------

VolatileSlice VolatileSlice::offset(size_t off) const {
    if (off > size_) {
        throw std::out_of_range("VolatileSlice::offset out of range");
    }
    return VolatileSlice(addr_ + off, size_ - off);
}

VolatileSlice VolatileSlice::subslice(size_t start, size_t len) const {
    if (start > size_ || len > size_ - start) {
        throw std::out_of_range("VolatileSlice::subslice out of range");
    }
    return VolatileSlice(addr_ + start, len);
}

// ---------------------------------------------------------------------------
// DescriptorChainConsumer
// ---------------------------------------------------------------------------

DescriptorChainConsumer::DescriptorChainConsumer(
    std::deque<VolatileSlice> buffers)
    : buffers_(std::move(buffers)) {}

size_t DescriptorChainConsumer::available_bytes() const {
    size_t total = 0;
    for (const auto& vs : buffers_) {
        total += vs.len();
    }
    return total;
}

DescriptorChainConsumer DescriptorChainConsumer::split_at(size_t offset) {
    size_t avail = available_bytes();
    if (offset > avail) {
        throw DescriptorException(DescriptorError::SplitOutOfBounds,
                                  "split_at offset exceeds available bytes");
    }

    // Collect all slices into a flat list, then partition at offset
    std::deque<VolatileSlice> before;
    std::deque<VolatileSlice> after;
    size_t acc = 0;

    for (auto& vs : buffers_) {
        if (acc >= offset) {
            // Everything from here goes to 'after'
            after.push_back(vs);
        } else if (acc + vs.len() <= offset) {
            // Entire slice fits in 'before'
            before.push_back(vs);
        } else {
            // This slice straddles the split point
            size_t split_pos = offset - acc;
            before.push_back(vs.subslice(0, split_pos));
            after.push_back(vs.offset(split_pos));
        }
        acc += vs.len();
    }

    buffers_ = std::move(before);
    return DescriptorChainConsumer(std::move(after));
}

// ---------------------------------------------------------------------------
// Reader
// ---------------------------------------------------------------------------

Reader::Reader(std::deque<VolatileSlice> buffers)
    : buffer_(std::move(buffers)) {}

size_t Reader::read(void* buf, size_t len) {
    auto dst = static_cast<uint8_t*>(buf);
    return buffer_.consume(
        len, [dst](const std::vector<VolatileSlice>& bufs) {
            size_t off = 0;
            for (const auto& vs : bufs) {
                std::memcpy(dst + off, vs.ptr(), vs.len());
                off += vs.len();
            }
            return off;
        });
}

void Reader::read_exact(void* buf, size_t len) {
    size_t n = read(buf, len);
    if (n != len) {
        throw std::system_error(EIO, std::generic_category(),
                                "unexpected end of descriptor chain");
    }
}

ssize_t Reader::write_to_file_at(int fd, size_t count, uint64_t offset,
                                 std::optional<int> flags) {
    ssize_t result = 0;
    buffer_.consume(count,
                    [fd, offset, flags, &result](
                        const std::vector<VolatileSlice>& bufs) -> size_t {
                        std::vector<struct iovec> iovs;
                        iovs.reserve(bufs.size());
                        for (const auto& vs : bufs) {
                            iovs.push_back(vs.to_iovec());
                        }

                        int iovcnt = static_cast<int>(iovs.size());
#ifdef SYS_pwritev2
                        if (flags.has_value()) {
                            result = ::syscall(SYS_pwritev2, fd, iovs.data(),
                                               iovcnt,
                                               static_cast<off64_t>(offset),
                                               flags.value());
                        } else {
                            result = ::pwritev(fd, iovs.data(), iovcnt,
                                               static_cast<off64_t>(offset));
                        }
#else
                        (void)flags;
                        result = ::pwritev(fd, iovs.data(), iovcnt,
                                           static_cast<off64_t>(offset));
#endif
                        if (result < 0) {
                            throw std::system_error(
                                errno, std::generic_category(), "pwritev");
                        }
                        return static_cast<size_t>(result);
                    });
    return result;
}

size_t Reader::available_bytes() const { return buffer_.available_bytes(); }

size_t Reader::bytes_read() const { return buffer_.bytes_consumed(); }

Reader Reader::split_at(size_t offset) {
    auto remainder = buffer_.split_at(offset);
    Reader other(std::deque<VolatileSlice>{});
    other.buffer_ = std::move(remainder);
    return other;
}

// ---------------------------------------------------------------------------
// Writer
// ---------------------------------------------------------------------------

Writer::Writer(std::deque<VolatileSlice> buffers)
    : buffer_(std::move(buffers)) {}

size_t Writer::write(const void* buf, size_t len) {
    auto src = static_cast<const uint8_t*>(buf);
    return buffer_.consume(
        len, [src](const std::vector<VolatileSlice>& bufs) {
            size_t off = 0;
            for (const auto& vs : bufs) {
                std::memcpy(vs.ptr(), src + off, vs.len());
                off += vs.len();
            }
            return off;
        });
}

void Writer::write_all(const void* buf, size_t len) {
    auto src = static_cast<const uint8_t*>(buf);
    size_t written = 0;
    while (written < len) {
        size_t n = write(src + written, len - written);
        if (n == 0) {
            throw std::system_error(EIO, std::generic_category(),
                                    "no space left in descriptor chain");
        }
        written += n;
    }
}

ssize_t Writer::read_from_file_at(int fd, size_t count, uint64_t offset,
                                  std::optional<int> flags) {
    ssize_t result = 0;
    buffer_.consume(count,
                    [fd, offset, flags, &result](
                        const std::vector<VolatileSlice>& bufs) -> size_t {
                        std::vector<struct iovec> iovs;
                        iovs.reserve(bufs.size());
                        for (const auto& vs : bufs) {
                            iovs.push_back(vs.to_iovec());
                        }

                        int iovcnt = static_cast<int>(iovs.size());
#ifdef SYS_preadv2
                        if (flags.has_value()) {
                            result = ::syscall(SYS_preadv2, fd, iovs.data(),
                                               iovcnt,
                                               static_cast<off64_t>(offset),
                                               flags.value());
                        } else {
                            result = ::preadv(fd, iovs.data(), iovcnt,
                                              static_cast<off64_t>(offset));
                        }
#else
                        (void)flags;
                        result = ::preadv(fd, iovs.data(), iovcnt,
                                          static_cast<off64_t>(offset));
#endif
                        if (result < 0) {
                            throw std::system_error(
                                errno, std::generic_category(), "preadv");
                        }
                        return static_cast<size_t>(result);
                    });
    return result;
}

size_t Writer::available_bytes() const { return buffer_.available_bytes(); }

size_t Writer::bytes_written() const { return buffer_.bytes_consumed(); }

Writer Writer::split_at(size_t offset) {
    auto remainder = buffer_.split_at(offset);
    Writer other(std::deque<VolatileSlice>{});
    other.buffer_ = std::move(remainder);
    return other;
}

}  // namespace virtiofsd
