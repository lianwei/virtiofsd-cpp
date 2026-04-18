#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <optional>
#include <stdexcept>
#include <system_error>
#include <sys/uio.h>
#include <vector>

namespace virtiofsd {

// Represents a contiguous region of memory (possibly in guest RAM)
class VolatileSlice {
public:
    VolatileSlice(uint8_t* addr, size_t size) : addr_(addr), size_(size) {}

    uint8_t* ptr() const { return addr_; }
    size_t len() const { return size_; }

    // Create a sub-slice starting at offset with remaining length
    VolatileSlice offset(size_t off) const;
    // Create a sub-slice [start, start+len)
    VolatileSlice subslice(size_t start, size_t len) const;

    // Convert to iovec for preadv2/pwritev2
    struct iovec to_iovec() const { return {addr_, size_}; }

private:
    uint8_t* addr_;
    size_t size_;
};

// Error types for descriptor chain operations
enum class DescriptorError {
    DescriptorChainOverflow,
    FindMemoryRegion,
    InvalidChain,
    SplitOutOfBounds,
};

class DescriptorException : public std::runtime_error {
public:
    DescriptorException(DescriptorError code, const std::string& msg)
        : std::runtime_error(msg), code_(code) {}
    DescriptorError code() const { return code_; }

private:
    DescriptorError code_;
};

// Forward declarations
class Reader;
class Writer;

// Internal helper that manages consuming bytes from a chain of VolatileSlices
class DescriptorChainConsumer {
public:
    explicit DescriptorChainConsumer(std::deque<VolatileSlice> buffers);

    size_t available_bytes() const;
    size_t bytes_consumed() const { return bytes_consumed_; }

    // Consume up to count bytes, calling f with the relevant slices.
    // f receives a vector of VolatileSlice values (the last one may be
    // trimmed) and must return the number of bytes actually consumed
    // (which must be <= total length of the slices).
    template <typename F>
    size_t consume(size_t count, F&& f);

    // Split at offset: returns a new consumer owning bytes [offset, end).
    // This consumer retains bytes [0, offset).
    DescriptorChainConsumer split_at(size_t offset);

private:
    std::deque<VolatileSlice> buffers_;
    size_t bytes_consumed_ = 0;
};

// Provides high-level interface for reading from descriptor chain buffers
class Reader {
public:
    explicit Reader(std::deque<VolatileSlice> buffers);

    // Read a trivially-copyable object from the chain
    template <typename T>
    T read_obj();

    // Read exactly len bytes into buf; throws on short read
    void read_exact(void* buf, size_t len);

    // Read up to len bytes into buf, returns bytes read
    size_t read(void* buf, size_t len);

    // Write data from descriptor chain to file at offset (pwritev2)
    ssize_t write_to_file_at(int fd, size_t count, uint64_t offset,
                             std::optional<int> flags = std::nullopt);

    size_t available_bytes() const;
    size_t bytes_read() const;

    // Split into two readers at offset
    Reader split_at(size_t offset);

private:
    DescriptorChainConsumer buffer_;
};

// Provides high-level interface for writing to descriptor chain buffers
class Writer {
public:
    explicit Writer(std::deque<VolatileSlice> buffers);

    // Write a trivially-copyable object to the chain
    template <typename T>
    void write_obj(const T& val);

    // Write exactly len bytes from buf; throws on short write
    void write_all(const void* buf, size_t len);

    // Write up to len bytes from buf, returns bytes written
    size_t write(const void* buf, size_t len);

    // Read data from file at offset into descriptor chain (preadv2)
    ssize_t read_from_file_at(int fd, size_t count, uint64_t offset,
                              std::optional<int> flags = std::nullopt);

    size_t available_bytes() const;
    size_t bytes_written() const;

    // Split into two writers at offset
    Writer split_at(size_t offset);

    // No-op flush (writes go directly to memory)
    void flush() {}

private:
    DescriptorChainConsumer buffer_;
};

// ---------------------------------------------------------------------------
// Template implementations (must be in header)
// ---------------------------------------------------------------------------

template <typename F>
size_t DescriptorChainConsumer::consume(size_t count, F&& f) {
    if (count == 0) return 0;

    // Collect slices up to `count` bytes, trimming the last one if needed
    size_t buflen = 0;
    std::vector<VolatileSlice> bufs;
    for (auto& vs : buffers_) {
        if (buflen >= count) break;
        size_t need = count - buflen;
        if (vs.len() <= need) {
            bufs.push_back(vs);
            buflen += vs.len();
        } else {
            bufs.push_back(vs.subslice(0, need));
            buflen += need;
        }
    }
    if (bufs.empty()) return 0;

    size_t bytes = f(bufs);

    // Overflow check
    size_t new_total = bytes_consumed_ + bytes;
    if (new_total < bytes_consumed_) {
        throw DescriptorException(DescriptorError::DescriptorChainOverflow,
                                  "descriptor chain byte count overflow");
    }

    // Advance buffers past consumed bytes
    size_t rem = bytes;
    while (!buffers_.empty() && rem > 0) {
        auto& front = buffers_.front();
        if (rem < front.len()) {
            buffers_.front() = front.offset(rem);
            break;
        }
        rem -= front.len();
        buffers_.pop_front();
    }

    bytes_consumed_ = new_total;
    return bytes;
}

template <typename T>
T Reader::read_obj() {
    static_assert(std::is_trivially_copyable_v<T>,
                  "read_obj requires a trivially copyable type");
    T obj;
    read_exact(&obj, sizeof(T));
    return obj;
}

template <typename T>
void Writer::write_obj(const T& val) {
    static_assert(std::is_trivially_copyable_v<T>,
                  "write_obj requires a trivially copyable type");
    write_all(&val, sizeof(T));
}

}  // namespace virtiofsd
