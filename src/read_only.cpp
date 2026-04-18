#include "virtiofsd/read_only.h"

namespace virtiofsd {

ReadOnlyFs::ReadOnlyFs(std::shared_ptr<FileSystem> inner)
    : inner_(std::move(inner)) {}

// ========= Lifecycle (pass through) =========

uint64_t ReadOnlyFs::init(uint64_t capable) {
    return inner_->init(capable);
}

void ReadOnlyFs::destroy() {
    inner_->destroy();
}

// ========= Lookup & Forget (pass through) =========

Entry ReadOnlyFs::lookup(const Context& ctx, Inode parent, const char* name) {
    return inner_->lookup(ctx, parent, name);
}

void ReadOnlyFs::forget(const Context& ctx, Inode inode, uint64_t count) {
    inner_->forget(ctx, inode, count);
}

void ReadOnlyFs::batch_forget(
    const Context& ctx,
    const std::vector<std::pair<Inode, uint64_t>>& requests) {
    inner_->batch_forget(ctx, requests);
}

// ========= Attributes =========

std::pair<struct stat, Duration> ReadOnlyFs::getattr(
    const Context& ctx, Inode inode, std::optional<Handle> handle) {
    return inner_->getattr(ctx, inode, handle);
}

std::pair<struct stat, Duration> ReadOnlyFs::setattr(
    const Context& ctx, Inode inode, const struct stat& attr,
    std::optional<Handle> handle, uint32_t valid) {
    throw_read_only();
}

// ========= Symlinks =========

std::vector<uint8_t> ReadOnlyFs::readlink(const Context& ctx, Inode inode) {
    return inner_->readlink(ctx, inode);
}

Entry ReadOnlyFs::symlink(const Context& ctx, const char* linkname,
                          Inode parent, const char* name,
                          const Extensions& ext) {
    throw_read_only();
}

// ========= Node Creation (all EROFS) =========

Entry ReadOnlyFs::mknod(const Context& ctx, Inode parent, const char* name,
                        uint32_t mode, uint32_t rdev, uint32_t umask,
                        const Extensions& ext) {
    throw_read_only();
}

Entry ReadOnlyFs::mkdir(const Context& ctx, Inode parent, const char* name,
                        uint32_t mode, uint32_t umask,
                        const Extensions& ext) {
    throw_read_only();
}

std::tuple<Entry, std::optional<Handle>, uint32_t> ReadOnlyFs::create(
    const Context& ctx, Inode parent, const char* name,
    uint32_t mode, bool kill_priv, uint32_t flags, uint32_t umask,
    const Extensions& ext) {
    throw_read_only();
}

void ReadOnlyFs::unlink(const Context& ctx, Inode parent, const char* name) {
    throw_read_only();
}

void ReadOnlyFs::rmdir(const Context& ctx, Inode parent, const char* name) {
    throw_read_only();
}

// ========= Links & Renames (EROFS) =========

Entry ReadOnlyFs::link(const Context& ctx, Inode inode,
                       Inode newparent, const char* newname) {
    throw_read_only();
}

void ReadOnlyFs::rename(const Context& ctx, Inode olddir, const char* oldname,
                        Inode newdir, const char* newname, uint32_t flags) {
    throw_read_only();
}

// ========= File I/O =========

std::pair<std::optional<Handle>, uint32_t> ReadOnlyFs::open(
    const Context& ctx, Inode inode, bool kill_priv, uint32_t flags) {
    return inner_->open(ctx, inode, kill_priv, flags);
}

ssize_t ReadOnlyFs::read(const Context& ctx, Inode inode, Handle handle,
                         ZeroCopyWriter& w, uint32_t size, uint64_t offset,
                         std::optional<uint64_t> lock_owner, uint32_t flags) {
    return inner_->read(ctx, inode, handle, w, size, offset, lock_owner, flags);
}

ssize_t ReadOnlyFs::write(const Context& ctx, Inode inode, Handle handle,
                          ZeroCopyReader& r, uint32_t size, uint64_t offset,
                          std::optional<uint64_t> lock_owner,
                          bool delayed_write, bool kill_priv, uint32_t flags) {
    throw_read_only();
}

void ReadOnlyFs::flush(const Context& ctx, Inode inode, Handle handle,
                       uint64_t lock_owner) {
    inner_->flush(ctx, inode, handle, lock_owner);
}

void ReadOnlyFs::fsync(const Context& ctx, Inode inode, bool datasync,
                       Handle handle) {
    inner_->fsync(ctx, inode, datasync, handle);
}

void ReadOnlyFs::release(const Context& ctx, Inode inode, uint32_t flags,
                         Handle handle, bool flush, bool flock_release,
                         std::optional<uint64_t> lock_owner) {
    inner_->release(ctx, inode, flags, handle, flush, flock_release, lock_owner);
}

void ReadOnlyFs::fallocate(const Context& ctx, Inode inode, Handle handle,
                           uint32_t mode, uint64_t offset, uint64_t length) {
    throw_read_only();
}

// ========= Directories (pass through) =========

std::pair<std::optional<Handle>, uint32_t> ReadOnlyFs::opendir(
    const Context& ctx, Inode inode, uint32_t flags) {
    return inner_->opendir(ctx, inode, flags);
}

std::unique_ptr<DirectoryIterator> ReadOnlyFs::readdir(
    const Context& ctx, Inode inode, Handle handle,
    uint32_t size, uint64_t offset) {
    return inner_->readdir(ctx, inode, handle, size, offset);
}

std::unique_ptr<DirectoryIterator> ReadOnlyFs::readdirplus(
    const Context& ctx, Inode inode, Handle handle,
    uint32_t size, uint64_t offset) {
    return inner_->readdirplus(ctx, inode, handle, size, offset);
}

void ReadOnlyFs::releasedir(const Context& ctx, Inode inode,
                            uint32_t flags, Handle handle) {
    inner_->releasedir(ctx, inode, flags, handle);
}

void ReadOnlyFs::fsyncdir(const Context& ctx, Inode inode,
                          bool datasync, Handle handle) {
    inner_->fsyncdir(ctx, inode, datasync, handle);
}

// ========= Extended Attributes =========

void ReadOnlyFs::setxattr(const Context& ctx, Inode inode, const char* name,
                          const uint8_t* value, size_t size,
                          uint32_t flags, uint32_t extra_flags) {
    throw_read_only();
}

GetxattrReply ReadOnlyFs::getxattr(const Context& ctx, Inode inode,
                                   const char* name, uint32_t size) {
    return inner_->getxattr(ctx, inode, name, size);
}

ListxattrReply ReadOnlyFs::listxattr(const Context& ctx, Inode inode,
                                     uint32_t size) {
    return inner_->listxattr(ctx, inode, size);
}

void ReadOnlyFs::removexattr(const Context& ctx, Inode inode, const char* name) {
    throw_read_only();
}

// ========= Misc =========

void ReadOnlyFs::access(const Context& ctx, Inode inode, uint32_t mask) {
    inner_->access(ctx, inode, mask);
}

struct statvfs ReadOnlyFs::statfs(const Context& ctx, Inode inode) {
    return inner_->statfs(ctx, inode);
}

uint64_t ReadOnlyFs::lseek(const Context& ctx, Inode inode, Handle handle,
                           uint64_t offset, uint32_t whence) {
    return inner_->lseek(ctx, inode, handle, offset, whence);
}

ssize_t ReadOnlyFs::copy_file_range(const Context& ctx,
    Inode inode_in, Handle handle_in, uint64_t off_in,
    Inode inode_out, Handle handle_out, uint64_t off_out,
    uint64_t len, uint64_t flags) {
    throw_read_only();
}

void ReadOnlyFs::syncfs(const Context& ctx, Inode inode) {
    throw_read_only();
}

// ========= Locking =========

void ReadOnlyFs::getlk(const Context& ctx, Inode inode, Handle handle,
                       uint64_t owner, struct flock* lock) {
    inner_->getlk(ctx, inode, handle, owner, lock);
}

void ReadOnlyFs::setlk(const Context& ctx, Inode inode, Handle handle,
                       uint64_t owner, struct flock* lock, bool sleep) {
    throw_read_only();
}

} // namespace virtiofsd
