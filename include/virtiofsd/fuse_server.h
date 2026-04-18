#pragma once

#include "virtiofsd/descriptor_utils.h"
#include "virtiofsd/filesystem.h"
#include "virtiofsd/fuse_protocol.h"
#include <atomic>
#include <memory>
#include <cstdio>

namespace virtiofsd {

class Server {
public:
    explicit Server(std::shared_ptr<FileSystem> fs);

    // Process one FUSE message. Returns total bytes written to writer.
    size_t handle_message(Reader& reader, Writer& writer);

    // Called on device reset
    size_t destroy();

    // Serialization pass-through (for migration)
    void prepare_serialization(std::shared_ptr<std::atomic<bool>> cancel);
    void serialize(int fd);
    void deserialize_and_apply(int fd);

    std::shared_ptr<FileSystem> fs() const { return fs_; }

private:
    // Individual opcode handlers
    size_t do_init(const fuse::InHeader& hdr, Reader& r, Writer& w);
    size_t do_lookup(const fuse::InHeader& hdr, Reader& r, Writer& w);
    size_t do_forget(const fuse::InHeader& hdr, Reader& r);
    size_t do_getattr(const fuse::InHeader& hdr, Reader& r, Writer& w);
    size_t do_setattr(const fuse::InHeader& hdr, Reader& r, Writer& w);
    size_t do_readlink(const fuse::InHeader& hdr, Writer& w);
    size_t do_symlink(const fuse::InHeader& hdr, Reader& r, Writer& w);
    size_t do_mknod(const fuse::InHeader& hdr, Reader& r, Writer& w);
    size_t do_mkdir(const fuse::InHeader& hdr, Reader& r, Writer& w);
    size_t do_unlink(const fuse::InHeader& hdr, Reader& r, Writer& w);
    size_t do_rmdir(const fuse::InHeader& hdr, Reader& r, Writer& w);
    size_t do_rename(const fuse::InHeader& hdr, Reader& r, Writer& w);
    size_t do_link(const fuse::InHeader& hdr, Reader& r, Writer& w);
    size_t do_open(const fuse::InHeader& hdr, Reader& r, Writer& w);
    size_t do_read(const fuse::InHeader& hdr, Reader& r, Writer& w);
    size_t do_write(const fuse::InHeader& hdr, Reader& r, Writer& w);
    size_t do_statfs(const fuse::InHeader& hdr, Writer& w);
    size_t do_release(const fuse::InHeader& hdr, Reader& r, Writer& w);
    size_t do_fsync(const fuse::InHeader& hdr, Reader& r, Writer& w);
    size_t do_setxattr(const fuse::InHeader& hdr, Reader& r, Writer& w);
    size_t do_getxattr(const fuse::InHeader& hdr, Reader& r, Writer& w);
    size_t do_listxattr(const fuse::InHeader& hdr, Reader& r, Writer& w);
    size_t do_removexattr(const fuse::InHeader& hdr, Reader& r, Writer& w);
    size_t do_flush(const fuse::InHeader& hdr, Reader& r, Writer& w);
    size_t do_opendir(const fuse::InHeader& hdr, Reader& r, Writer& w);
    size_t do_readdir(const fuse::InHeader& hdr, Reader& r, Writer& w);
    size_t do_readdirplus(const fuse::InHeader& hdr, Reader& r, Writer& w);
    size_t do_releasedir(const fuse::InHeader& hdr, Reader& r, Writer& w);
    size_t do_fsyncdir(const fuse::InHeader& hdr, Reader& r, Writer& w);
    size_t do_access(const fuse::InHeader& hdr, Reader& r, Writer& w);
    size_t do_create(const fuse::InHeader& hdr, Reader& r, Writer& w);
    size_t do_batch_forget(const fuse::InHeader& hdr, Reader& r, Writer& w);
    size_t do_fallocate(const fuse::InHeader& hdr, Reader& r, Writer& w);
    size_t do_lseek(const fuse::InHeader& hdr, Reader& r, Writer& w);
    size_t do_copyfilerange(const fuse::InHeader& hdr, Reader& r, Writer& w);
    size_t do_syncfs(const fuse::InHeader& hdr, Writer& w);
    size_t do_rename2(const fuse::InHeader& hdr, Reader& r, Writer& w);

    // Helper to create Context from InHeader
    static Context make_context(const fuse::InHeader& hdr);

    // Reply helpers
    size_t reply_ok(Writer& w, uint64_t unique,
                    const void* out = nullptr, size_t out_size = 0,
                    const void* data = nullptr, size_t data_size = 0);
    size_t reply_error(Writer& w, uint64_t unique, int error);
    size_t reply_readdir(Writer& w, uint64_t unique, size_t data_len);

    // Dirent encoding
    static size_t add_dirent(Writer& cursor, size_t max_remaining,
                              const DirEntry& d, const fuse::EntryOut* entry_out);

    // Extension parsing helpers
    Extensions get_extensions(size_t skip, const uint8_t* buf, size_t buf_len);
    std::optional<SecContext> parse_security_context(uint32_t nr_secctx,
                                                     const uint8_t* data, size_t len);
    std::vector<uint32_t> parse_sup_groups(const uint8_t* data, size_t len);

    std::shared_ptr<FileSystem> fs_;
    std::atomic<uint64_t> options_{0};
};

}  // namespace virtiofsd
