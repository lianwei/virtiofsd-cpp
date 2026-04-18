#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <tuple>
#include <utility>
#include <variant>
#include <vector>
#include <sys/stat.h>
#include <sys/statvfs.h>

namespace virtiofsd {

using Inode = uint64_t;
using Handle = uint64_t;
using Duration = std::chrono::nanoseconds;

// Entry returned by lookup, create, mkdir, mknod, symlink, link
struct Entry {
    Inode inode = 0;          // 0 = negative entry
    uint64_t generation = 0;
    struct stat attr = {};
    Duration attr_timeout = Duration::zero();
    Duration entry_timeout = Duration::zero();
};

// Directory entry for readdir iteration
struct DirEntry {
    uint64_t ino = 0;
    uint64_t offset = 0;     // Non-zero opaque cookie
    uint32_t type = 0;       // DT_REG, DT_DIR, etc.
    std::string_view name;
};

// Caller context from FUSE request header
struct Context {
    uint32_t uid = 0;
    uint32_t gid = 0;
    int32_t pid = 0;
};

// Security context for create/mkdir/symlink/mknod
struct SecContext {
    std::string name;
    std::vector<uint8_t> secctx;
};

// Extensions passed to create/mkdir/symlink/mknod
struct Extensions {
    std::optional<SecContext> secctx;
    std::vector<uint32_t> sup_gids;
};

// Result types for xattr operations
struct GetxattrReply {
    enum Type { Value, Count };
    Type type;
    std::vector<uint8_t> value;  // used when type == Value
    uint32_t count = 0;          // used when type == Count
};

struct ListxattrReply {
    enum Type { Names, Count };
    Type type;
    std::vector<uint8_t> names;  // used when type == Names
    uint32_t count = 0;          // used when type == Count
};

// Interface for zero-copy I/O between guest memory and host files
class ZeroCopyWriter {
public:
    virtual ~ZeroCopyWriter() = default;
    // Read from file at offset, write to guest memory
    virtual ssize_t read_from_file_at(int fd, size_t count, off_t offset,
                                       std::optional<int> flags = std::nullopt) = 0;
    virtual size_t available_bytes() const = 0;
    virtual size_t bytes_written() const = 0;
    virtual size_t write(const void* buf, size_t count) = 0;
};

class ZeroCopyReader {
public:
    virtual ~ZeroCopyReader() = default;
    // Write to file at offset, reading from guest memory
    virtual ssize_t write_to_file_at(int fd, size_t count, off_t offset,
                                      std::optional<int> flags = std::nullopt) = 0;
    virtual size_t available_bytes() const = 0;
    virtual size_t bytes_consumed() const = 0;
    virtual size_t read(void* buf, size_t count) = 0;
};

// Directory iterator interface
class DirectoryIterator {
public:
    virtual ~DirectoryIterator() = default;
    virtual bool next(DirEntry& entry) = 0;
};

// Main filesystem interface - 38+ methods
// All methods may throw std::system_error on failure
class FileSystem {
public:
    virtual ~FileSystem() = default;

    // ========= Lifecycle =========
    // Initialize filesystem, negotiate features
    // capable: features supported by the kernel
    // Returns: features enabled by the filesystem
    virtual uint64_t init(uint64_t capable) = 0;
    virtual void destroy() = 0;

    // ========= Lookup & Forget =========
    virtual Entry lookup(const Context& ctx, Inode parent, const char* name) = 0;
    virtual void forget(const Context& ctx, Inode inode, uint64_t count) = 0;
    virtual void batch_forget(const Context& ctx,
                              const std::vector<std::pair<Inode, uint64_t>>& requests) = 0;

    // ========= Attributes =========
    // Returns (stat, attr_timeout)
    virtual std::pair<struct stat, Duration> getattr(
        const Context& ctx, Inode inode, std::optional<Handle> handle) = 0;
    virtual std::pair<struct stat, Duration> setattr(
        const Context& ctx, Inode inode, const struct stat& attr,
        std::optional<Handle> handle, uint32_t valid) = 0;

    // ========= Symlinks =========
    virtual std::vector<uint8_t> readlink(const Context& ctx, Inode inode) = 0;
    virtual Entry symlink(const Context& ctx, const char* linkname,
                          Inode parent, const char* name,
                          const Extensions& ext) = 0;

    // ========= Node Creation =========
    virtual Entry mknod(const Context& ctx, Inode parent, const char* name,
                        uint32_t mode, uint32_t rdev, uint32_t umask,
                        const Extensions& ext) = 0;
    virtual Entry mkdir(const Context& ctx, Inode parent, const char* name,
                        uint32_t mode, uint32_t umask,
                        const Extensions& ext) = 0;
    // Returns (Entry, optional Handle, open_flags)
    virtual std::tuple<Entry, std::optional<Handle>, uint32_t> create(
        const Context& ctx, Inode parent, const char* name,
        uint32_t mode, bool kill_priv, uint32_t flags, uint32_t umask,
        const Extensions& ext) = 0;
    virtual void unlink(const Context& ctx, Inode parent, const char* name) = 0;
    virtual void rmdir(const Context& ctx, Inode parent, const char* name) = 0;

    // ========= Links & Renames =========
    virtual Entry link(const Context& ctx, Inode inode,
                       Inode newparent, const char* newname) = 0;
    virtual void rename(const Context& ctx, Inode olddir, const char* oldname,
                        Inode newdir, const char* newname, uint32_t flags) = 0;

    // ========= File I/O =========
    // Returns (optional Handle, open_flags)
    virtual std::pair<std::optional<Handle>, uint32_t> open(
        const Context& ctx, Inode inode, bool kill_priv, uint32_t flags) = 0;
    virtual ssize_t read(const Context& ctx, Inode inode, Handle handle,
                         ZeroCopyWriter& w, uint32_t size, uint64_t offset,
                         std::optional<uint64_t> lock_owner, uint32_t flags) = 0;
    virtual ssize_t write(const Context& ctx, Inode inode, Handle handle,
                          ZeroCopyReader& r, uint32_t size, uint64_t offset,
                          std::optional<uint64_t> lock_owner,
                          bool delayed_write, bool kill_priv, uint32_t flags) = 0;
    virtual void flush(const Context& ctx, Inode inode, Handle handle,
                       uint64_t lock_owner) = 0;
    virtual void fsync(const Context& ctx, Inode inode, bool datasync,
                       Handle handle) = 0;
    virtual void release(const Context& ctx, Inode inode, uint32_t flags,
                         Handle handle, bool flush, bool flock_release,
                         std::optional<uint64_t> lock_owner) = 0;
    virtual void fallocate(const Context& ctx, Inode inode, Handle handle,
                           uint32_t mode, uint64_t offset, uint64_t length) = 0;

    // ========= Directories =========
    virtual std::pair<std::optional<Handle>, uint32_t> opendir(
        const Context& ctx, Inode inode, uint32_t flags) = 0;
    virtual std::unique_ptr<DirectoryIterator> readdir(
        const Context& ctx, Inode inode, Handle handle,
        uint32_t size, uint64_t offset) = 0;
    virtual std::unique_ptr<DirectoryIterator> readdirplus(
        const Context& ctx, Inode inode, Handle handle,
        uint32_t size, uint64_t offset) = 0;
    virtual void releasedir(const Context& ctx, Inode inode,
                            uint32_t flags, Handle handle) = 0;
    virtual void fsyncdir(const Context& ctx, Inode inode,
                          bool datasync, Handle handle) = 0;

    // ========= Extended Attributes =========
    virtual void setxattr(const Context& ctx, Inode inode, const char* name,
                          const uint8_t* value, size_t size,
                          uint32_t flags, uint32_t extra_flags) = 0;
    virtual GetxattrReply getxattr(const Context& ctx, Inode inode,
                                    const char* name, uint32_t size) = 0;
    virtual ListxattrReply listxattr(const Context& ctx, Inode inode,
                                      uint32_t size) = 0;
    virtual void removexattr(const Context& ctx, Inode inode, const char* name) = 0;

    // ========= Misc =========
    virtual void access(const Context& ctx, Inode inode, uint32_t mask) = 0;
    virtual struct statvfs statfs(const Context& ctx, Inode inode) = 0;
    virtual uint64_t lseek(const Context& ctx, Inode inode, Handle handle,
                           uint64_t offset, uint32_t whence) = 0;
    virtual ssize_t copy_file_range(const Context& ctx,
        Inode inode_in, Handle handle_in, uint64_t off_in,
        Inode inode_out, Handle handle_out, uint64_t off_out,
        uint64_t len, uint64_t flags) = 0;
    virtual void syncfs(const Context& ctx, Inode inode) = 0;

    // ========= Locking (optional, default returns ENOSYS) =========
    virtual void getlk(const Context& ctx, Inode inode, Handle handle,
                       uint64_t owner, struct flock* lock) {
        throw std::system_error(ENOSYS, std::system_category());
    }
    virtual void setlk(const Context& ctx, Inode inode, Handle handle,
                       uint64_t owner, struct flock* lock, bool sleep) {
        throw std::system_error(ENOSYS, std::system_category());
    }

    // ========= Ioctl (optional) =========
    virtual void ioctl(const Context& ctx, Inode inode, Handle handle,
                       uint32_t flags, uint32_t cmd, uint64_t arg,
                       uint32_t in_size, uint32_t out_size) {
        throw std::system_error(ENOSYS, std::system_category());
    }

    // ========= TmpFile (optional) =========
    virtual std::tuple<Entry, std::optional<Handle>, uint32_t> tmpfile(
        const Context& ctx, Inode parent, uint32_t mode,
        uint32_t flags, uint32_t umask) {
        throw std::system_error(ENOSYS, std::system_category());
    }
};

// Migration support (optional interface)
class SerializableFileSystem {
public:
    virtual ~SerializableFileSystem() = default;
    virtual void prepare_serialization(std::atomic<bool>& cancel) {}
    virtual void serialize(int state_pipe_fd) {}
    virtual void deserialize_and_apply(int state_pipe_fd) {}
};

} // namespace virtiofsd
