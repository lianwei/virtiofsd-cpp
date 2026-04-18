#pragma once

#include "virtiofsd/filesystem.h"

#include <cerrno>
#include <memory>
#include <system_error>

namespace virtiofsd {

/// Wraps any FileSystem and rejects write operations with EROFS.
/// Read operations are passed through to the inner filesystem.
class ReadOnlyFs : public FileSystem {
public:
    explicit ReadOnlyFs(std::shared_ptr<FileSystem> inner);
    ~ReadOnlyFs() override = default;

    // Lifecycle
    uint64_t init(uint64_t capable) override;
    void destroy() override;

    // Lookup & Forget
    Entry lookup(const Context& ctx, Inode parent, const char* name) override;
    void forget(const Context& ctx, Inode inode, uint64_t count) override;
    void batch_forget(const Context& ctx,
                      const std::vector<std::pair<Inode, uint64_t>>& requests) override;

    // Attributes
    std::pair<struct stat, Duration> getattr(
        const Context& ctx, Inode inode, std::optional<Handle> handle) override;
    std::pair<struct stat, Duration> setattr(
        const Context& ctx, Inode inode, const struct stat& attr,
        std::optional<Handle> handle, uint32_t valid) override;

    // Symlinks
    std::vector<uint8_t> readlink(const Context& ctx, Inode inode) override;
    Entry symlink(const Context& ctx, const char* linkname,
                  Inode parent, const char* name,
                  const Extensions& ext) override;

    // Node Creation
    Entry mknod(const Context& ctx, Inode parent, const char* name,
                uint32_t mode, uint32_t rdev, uint32_t umask,
                const Extensions& ext) override;
    Entry mkdir(const Context& ctx, Inode parent, const char* name,
                uint32_t mode, uint32_t umask,
                const Extensions& ext) override;
    std::tuple<Entry, std::optional<Handle>, uint32_t> create(
        const Context& ctx, Inode parent, const char* name,
        uint32_t mode, bool kill_priv, uint32_t flags, uint32_t umask,
        const Extensions& ext) override;
    void unlink(const Context& ctx, Inode parent, const char* name) override;
    void rmdir(const Context& ctx, Inode parent, const char* name) override;

    // Links & Renames
    Entry link(const Context& ctx, Inode inode,
               Inode newparent, const char* newname) override;
    void rename(const Context& ctx, Inode olddir, const char* oldname,
                Inode newdir, const char* newname, uint32_t flags) override;

    // File I/O
    std::pair<std::optional<Handle>, uint32_t> open(
        const Context& ctx, Inode inode, bool kill_priv, uint32_t flags) override;
    ssize_t read(const Context& ctx, Inode inode, Handle handle,
                 ZeroCopyWriter& w, uint32_t size, uint64_t offset,
                 std::optional<uint64_t> lock_owner, uint32_t flags) override;
    ssize_t write(const Context& ctx, Inode inode, Handle handle,
                  ZeroCopyReader& r, uint32_t size, uint64_t offset,
                  std::optional<uint64_t> lock_owner,
                  bool delayed_write, bool kill_priv, uint32_t flags) override;
    void flush(const Context& ctx, Inode inode, Handle handle,
               uint64_t lock_owner) override;
    void fsync(const Context& ctx, Inode inode, bool datasync,
               Handle handle) override;
    void release(const Context& ctx, Inode inode, uint32_t flags,
                 Handle handle, bool flush, bool flock_release,
                 std::optional<uint64_t> lock_owner) override;
    void fallocate(const Context& ctx, Inode inode, Handle handle,
                   uint32_t mode, uint64_t offset, uint64_t length) override;

    // Directories
    std::pair<std::optional<Handle>, uint32_t> opendir(
        const Context& ctx, Inode inode, uint32_t flags) override;
    std::unique_ptr<DirectoryIterator> readdir(
        const Context& ctx, Inode inode, Handle handle,
        uint32_t size, uint64_t offset) override;
    std::unique_ptr<DirectoryIterator> readdirplus(
        const Context& ctx, Inode inode, Handle handle,
        uint32_t size, uint64_t offset) override;
    void releasedir(const Context& ctx, Inode inode,
                    uint32_t flags, Handle handle) override;
    void fsyncdir(const Context& ctx, Inode inode,
                  bool datasync, Handle handle) override;

    // Extended Attributes
    void setxattr(const Context& ctx, Inode inode, const char* name,
                  const uint8_t* value, size_t size,
                  uint32_t flags, uint32_t extra_flags) override;
    GetxattrReply getxattr(const Context& ctx, Inode inode,
                           const char* name, uint32_t size) override;
    ListxattrReply listxattr(const Context& ctx, Inode inode,
                             uint32_t size) override;
    void removexattr(const Context& ctx, Inode inode, const char* name) override;

    // Misc
    void access(const Context& ctx, Inode inode, uint32_t mask) override;
    struct statvfs statfs(const Context& ctx, Inode inode) override;
    uint64_t lseek(const Context& ctx, Inode inode, Handle handle,
                   uint64_t offset, uint32_t whence) override;
    ssize_t copy_file_range(const Context& ctx,
        Inode inode_in, Handle handle_in, uint64_t off_in,
        Inode inode_out, Handle handle_out, uint64_t off_out,
        uint64_t len, uint64_t flags) override;
    void syncfs(const Context& ctx, Inode inode) override;

    // Locking
    void getlk(const Context& ctx, Inode inode, Handle handle,
               uint64_t owner, struct flock* lock) override;
    void setlk(const Context& ctx, Inode inode, Handle handle,
               uint64_t owner, struct flock* lock, bool sleep) override;

private:
    std::shared_ptr<FileSystem> inner_;

    [[noreturn]] void throw_read_only() const {
        throw std::system_error(EROFS, std::system_category(),
                                "read-only filesystem");
    }
};

} // namespace virtiofsd
