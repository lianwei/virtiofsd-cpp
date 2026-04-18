#include "virtiofsd/fuse_server.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <system_error>
#include <unistd.h>
#include <vector>

namespace virtiofsd {

static constexpr uint8_t DIRENT_PADDING[7] = {0};
static constexpr const char* CURRENT_DIR_CSTR = ".";
static constexpr const char* PARENT_DIR_CSTR = "..";

// ZeroCopyWriter adapter wrapping a Writer
class WriterZeroCopy : public ZeroCopyWriter {
public:
    explicit WriterZeroCopy(Writer& w) : w_(w) {}

    ssize_t read_from_file_at(int fd, size_t count, off_t offset,
                               std::optional<int> flags) override {
        return w_.read_from_file_at(fd, count, static_cast<uint64_t>(offset), flags);
    }
    size_t available_bytes() const override { return w_.available_bytes(); }
    size_t bytes_written() const override { return w_.bytes_written(); }
    size_t write(const void* buf, size_t count) override { return w_.write(buf, count); }

private:
    Writer& w_;
};

// ZeroCopyReader adapter wrapping a Reader
class ReaderZeroCopy : public ZeroCopyReader {
public:
    explicit ReaderZeroCopy(Reader& r) : r_(r) {}

    ssize_t write_to_file_at(int fd, size_t count, off_t offset,
                              std::optional<int> flags) override {
        return r_.write_to_file_at(fd, count, static_cast<uint64_t>(offset), flags);
    }
    size_t available_bytes() const override { return r_.available_bytes(); }
    size_t bytes_consumed() const override { return r_.bytes_read(); }
    size_t read(void* buf, size_t count) override { return r_.read(buf, count); }

private:
    Reader& r_;
};

// ---------------------------------------------------------------------------
// Conversion helpers
// ---------------------------------------------------------------------------

static fuse::Attr stat_to_attr(const struct stat& st) {
    fuse::Attr a{};
    a.ino       = st.st_ino;
    a.size      = static_cast<uint64_t>(st.st_size);
    a.blocks    = static_cast<uint64_t>(st.st_blocks);
    a.atime     = static_cast<uint64_t>(st.st_atim.tv_sec);
    a.mtime     = static_cast<uint64_t>(st.st_mtim.tv_sec);
    a.ctime     = static_cast<uint64_t>(st.st_ctim.tv_sec);
    a.atimensec = static_cast<uint32_t>(st.st_atim.tv_nsec);
    a.mtimensec = static_cast<uint32_t>(st.st_mtim.tv_nsec);
    a.ctimensec = static_cast<uint32_t>(st.st_ctim.tv_nsec);
    a.mode      = st.st_mode;
    a.nlink     = static_cast<uint32_t>(st.st_nlink);
    a.uid       = st.st_uid;
    a.gid       = st.st_gid;
    a.rdev      = static_cast<uint32_t>(st.st_rdev);
    a.blksize   = static_cast<uint32_t>(st.st_blksize);
    a.flags     = 0;
    return a;
}

static fuse::EntryOut entry_to_out(const Entry& e) {
    fuse::EntryOut out{};
    out.nodeid          = e.inode;
    out.generation      = e.generation;
    auto entry_ns       = e.entry_timeout.count();
    out.entry_valid     = static_cast<uint64_t>(entry_ns / 1000000000LL);
    out.entry_valid_nsec = static_cast<uint32_t>(entry_ns % 1000000000LL);
    auto attr_ns        = e.attr_timeout.count();
    out.attr_valid      = static_cast<uint64_t>(attr_ns / 1000000000LL);
    out.attr_valid_nsec = static_cast<uint32_t>(attr_ns % 1000000000LL);
    out.attr            = stat_to_attr(e.attr);
    return out;
}

static struct stat setattr_in_to_stat(const fuse::SetattrIn& in) {
    struct stat st{};
    st.st_mode = in.mode;
    st.st_uid  = in.uid;
    st.st_gid  = in.gid;
    st.st_size = static_cast<off_t>(in.size);
    st.st_atim.tv_sec  = static_cast<time_t>(in.atime);
    st.st_atim.tv_nsec = in.atimensec;
    st.st_mtim.tv_sec  = static_cast<time_t>(in.mtime);
    st.st_mtim.tv_nsec = in.mtimensec;
    st.st_ctim.tv_sec  = static_cast<time_t>(in.ctime);
    st.st_ctim.tv_nsec = in.ctimensec;
    return st;
}

static fuse::Kstatfs statvfs_to_kstatfs(const struct statvfs& vfs) {
    fuse::Kstatfs k{};
    k.blocks  = vfs.f_blocks;
    k.bfree   = vfs.f_bfree;
    k.bavail  = vfs.f_bavail;
    k.files   = vfs.f_files;
    k.ffree   = vfs.f_ffree;
    k.bsize   = static_cast<uint32_t>(vfs.f_bsize);
    k.namelen = static_cast<uint32_t>(vfs.f_namemax);
    k.frsize  = static_cast<uint32_t>(vfs.f_frsize);
    return k;
}

// ---------------------------------------------------------------------------
// Server construction
// ---------------------------------------------------------------------------

Server::Server(std::shared_ptr<FileSystem> fs) : fs_(std::move(fs)) {}

// ---------------------------------------------------------------------------
// Context helper
// ---------------------------------------------------------------------------

Context Server::make_context(const fuse::InHeader& hdr) {
    return Context{hdr.uid, hdr.gid, static_cast<int32_t>(hdr.pid)};
}

// ---------------------------------------------------------------------------
// Reply helpers
// ---------------------------------------------------------------------------

size_t Server::reply_ok(Writer& w, uint64_t unique,
                         const void* out, size_t out_size,
                         const void* data, size_t data_size) {
    fuse::OutHeader oh{};
    oh.len    = static_cast<uint32_t>(sizeof(oh) + out_size + data_size);
    oh.error  = 0;
    oh.unique = unique;

    w.write_obj(oh);
    if (out && out_size > 0)
        w.write_all(out, out_size);
    if (data && data_size > 0)
        w.write_all(data, data_size);

    return oh.len;
}

size_t Server::reply_error(Writer& w, uint64_t unique, int error) {
    fuse::OutHeader oh{};
    oh.len    = static_cast<uint32_t>(sizeof(oh));
    oh.error  = -error;
    oh.unique = unique;

    w.write_obj(oh);
    return oh.len;
}

size_t Server::reply_readdir(Writer& w, uint64_t unique, size_t data_len) {
    fuse::OutHeader oh{};
    oh.len    = static_cast<uint32_t>(sizeof(oh) + data_len);
    oh.error  = 0;
    oh.unique = unique;

    w.write_obj(oh);
    return oh.len;
}

// ---------------------------------------------------------------------------
// Dirent encoding
// ---------------------------------------------------------------------------

size_t Server::add_dirent(Writer& cursor, size_t max_remaining,
                           const DirEntry& d, const fuse::EntryOut* entry_out) {
    uint32_t namelen = static_cast<uint32_t>(d.name.size());
    size_t dirent_len = sizeof(fuse::Dirent) + namelen;
    size_t padded = (dirent_len + 7) & ~static_cast<size_t>(7);
    size_t pad_bytes = padded - dirent_len;
    size_t total = entry_out ? (padded + sizeof(fuse::EntryOut)) : padded;

    if (max_remaining < total)
        return 0;

    if (entry_out)
        cursor.write_obj(*entry_out);

    fuse::Dirent de{};
    de.ino     = d.ino;
    de.off     = d.offset;
    de.namelen = namelen;
    de.type_   = d.type;

    cursor.write_obj(de);
    cursor.write_all(d.name.data(), namelen);
    if (pad_bytes > 0)
        cursor.write_all(DIRENT_PADDING, pad_bytes);

    return total;
}

// ---------------------------------------------------------------------------
// Extension parsing
// ---------------------------------------------------------------------------

std::optional<SecContext> Server::parse_security_context(
    uint32_t nr_secctx, const uint8_t* data, size_t len) {
    if (nr_secctx == 0 || len < sizeof(fuse::Secctx))
        return std::nullopt;

    fuse::Secctx sc;
    std::memcpy(&sc, data, sizeof(sc));
    size_t name_and_ctx_len = sc.size - sizeof(fuse::Secctx);
    if (sizeof(fuse::Secctx) + name_and_ctx_len > len)
        return std::nullopt;

    const uint8_t* payload = data + sizeof(fuse::Secctx);
    // Find null terminator for the name
    const uint8_t* nul = static_cast<const uint8_t*>(
        std::memchr(payload, '\0', name_and_ctx_len));
    if (!nul)
        return std::nullopt;

    size_t name_len = static_cast<size_t>(nul - payload);
    std::string name(reinterpret_cast<const char*>(payload), name_len);
    size_t ctx_offset = name_len + 1;
    size_t ctx_len = name_and_ctx_len - ctx_offset;

    SecContext result;
    result.name = std::move(name);
    result.secctx.assign(payload + ctx_offset, payload + ctx_offset + ctx_len);
    return result;
}

std::vector<uint32_t> Server::parse_sup_groups(const uint8_t* data, size_t len) {
    if (len < sizeof(fuse::SuppGroups))
        return {};

    fuse::SuppGroups sg;
    std::memcpy(&sg, data, sizeof(sg));

    size_t groups_bytes = sg.nr_groups * sizeof(uint32_t);
    if (sizeof(fuse::SuppGroups) + groups_bytes > len)
        return {};

    std::vector<uint32_t> groups(sg.nr_groups);
    std::memcpy(groups.data(), data + sizeof(fuse::SuppGroups), groups_bytes);
    return groups;
}

Extensions Server::get_extensions(size_t skip, const uint8_t* buf, size_t buf_len) {
    Extensions ext;
    if (buf_len <= skip)
        return ext;

    const uint8_t* ptr = buf + skip;
    size_t remaining = buf_len - skip;

    while (remaining >= sizeof(fuse::ExtHeader)) {
        fuse::ExtHeader eh;
        std::memcpy(&eh, ptr, sizeof(eh));
        if (eh.size < sizeof(fuse::ExtHeader) || eh.size > remaining)
            break;

        const uint8_t* ext_data = ptr + sizeof(fuse::ExtHeader);
        size_t ext_data_len = eh.size - sizeof(fuse::ExtHeader);

        if (eh.ext_type == fuse::EXT_SUP_GROUPS) {
            ext.sup_gids = parse_sup_groups(ext_data, ext_data_len);
        } else {
            // Security context: ext_type encodes nr_secctx in lower bits
            uint32_t nr_secctx = eh.ext_type & fuse::MAX_NR_SECCTX;
            ext.secctx = parse_security_context(nr_secctx, ext_data, ext_data_len);
        }

        ptr += eh.size;
        remaining -= eh.size;
    }

    return ext;
}

// ---------------------------------------------------------------------------
// Main dispatch
// ---------------------------------------------------------------------------

size_t Server::handle_message(Reader& reader, Writer& writer) {
    auto hdr = reader.read_obj<fuse::InHeader>();

    auto opcode = static_cast<fuse::Opcode>(hdr.opcode);

    try {
        switch (opcode) {
        case fuse::Opcode::Init:
            return do_init(hdr, reader, writer);
        case fuse::Opcode::Destroy:
            return destroy();
        case fuse::Opcode::Lookup:
            return do_lookup(hdr, reader, writer);
        case fuse::Opcode::Forget:
            return do_forget(hdr, reader);
        case fuse::Opcode::Getattr:
            return do_getattr(hdr, reader, writer);
        case fuse::Opcode::Setattr:
            return do_setattr(hdr, reader, writer);
        case fuse::Opcode::Readlink:
            return do_readlink(hdr, writer);
        case fuse::Opcode::Symlink:
            return do_symlink(hdr, reader, writer);
        case fuse::Opcode::Mknod:
            return do_mknod(hdr, reader, writer);
        case fuse::Opcode::Mkdir:
            return do_mkdir(hdr, reader, writer);
        case fuse::Opcode::Unlink:
            return do_unlink(hdr, reader, writer);
        case fuse::Opcode::Rmdir:
            return do_rmdir(hdr, reader, writer);
        case fuse::Opcode::Rename:
            return do_rename(hdr, reader, writer);
        case fuse::Opcode::Link:
            return do_link(hdr, reader, writer);
        case fuse::Opcode::Open:
            return do_open(hdr, reader, writer);
        case fuse::Opcode::Read:
            return do_read(hdr, reader, writer);
        case fuse::Opcode::Write:
            return do_write(hdr, reader, writer);
        case fuse::Opcode::Statfs:
            return do_statfs(hdr, writer);
        case fuse::Opcode::Release:
            return do_release(hdr, reader, writer);
        case fuse::Opcode::Fsync:
            return do_fsync(hdr, reader, writer);
        case fuse::Opcode::Setxattr:
            return do_setxattr(hdr, reader, writer);
        case fuse::Opcode::Getxattr:
            return do_getxattr(hdr, reader, writer);
        case fuse::Opcode::Listxattr:
            return do_listxattr(hdr, reader, writer);
        case fuse::Opcode::Removexattr:
            return do_removexattr(hdr, reader, writer);
        case fuse::Opcode::Flush:
            return do_flush(hdr, reader, writer);
        case fuse::Opcode::Opendir:
            return do_opendir(hdr, reader, writer);
        case fuse::Opcode::Readdir:
            return do_readdir(hdr, reader, writer);
        case fuse::Opcode::Readdirplus:
            return do_readdirplus(hdr, reader, writer);
        case fuse::Opcode::Releasedir:
            return do_releasedir(hdr, reader, writer);
        case fuse::Opcode::Fsyncdir:
            return do_fsyncdir(hdr, reader, writer);
        case fuse::Opcode::Access:
            return do_access(hdr, reader, writer);
        case fuse::Opcode::Create:
            return do_create(hdr, reader, writer);
        case fuse::Opcode::Interrupt:
            // No reply for interrupts
            return 0;
        case fuse::Opcode::BatchForget:
            return do_batch_forget(hdr, reader, writer);
        case fuse::Opcode::Fallocate:
            return do_fallocate(hdr, reader, writer);
        case fuse::Opcode::Lseek:
            return do_lseek(hdr, reader, writer);
        case fuse::Opcode::CopyFileRange:
            return do_copyfilerange(hdr, reader, writer);
        case fuse::Opcode::Syncfs:
            return do_syncfs(hdr, writer);
        case fuse::Opcode::Rename2:
            return do_rename2(hdr, reader, writer);

        // Unsupported opcodes
        case fuse::Opcode::Getlk:
        case fuse::Opcode::Setlk:
        case fuse::Opcode::Setlkw:
        case fuse::Opcode::Bmap:
        case fuse::Opcode::Ioctl:
        case fuse::Opcode::Poll:
        case fuse::Opcode::NotifyReply:
        case fuse::Opcode::SetupMapping:
        case fuse::Opcode::RemoveMapping:
        case fuse::Opcode::TmpFile:
            // TmpFile: virtiofsd does not support O_TMPFILE via FUSE
            // (Rust impl also returns ENOSYS for this opcode)
        default:
            return reply_error(writer, hdr.unique, ENOSYS);
        }
    } catch (const std::system_error& e) {
        int err = e.code().value();
        if (err == 0) err = EIO;
        return reply_error(writer, hdr.unique, err);
    }
}

// ---------------------------------------------------------------------------
// Lifecycle
// ---------------------------------------------------------------------------

size_t Server::destroy() {
    fs_->destroy();
    return 0;
}

void Server::prepare_serialization(std::shared_ptr<std::atomic<bool>> cancel) {
    auto sfs = std::dynamic_pointer_cast<SerializableFileSystem>(fs_);
    if (sfs && cancel)
        sfs->prepare_serialization(*cancel);
}

void Server::serialize(int fd) {
    auto sfs = std::dynamic_pointer_cast<SerializableFileSystem>(fs_);
    if (sfs)
        sfs->serialize(fd);
}

void Server::deserialize_and_apply(int fd) {
    auto sfs = std::dynamic_pointer_cast<SerializableFileSystem>(fs_);
    if (sfs)
        sfs->deserialize_and_apply(fd);
}

// ---------------------------------------------------------------------------
// do_init
// ---------------------------------------------------------------------------

size_t Server::do_init(const fuse::InHeader& hdr, Reader& r, Writer& w) {
    auto compat = r.read_obj<fuse::InitInCompat>();

    uint32_t flags2 = 0;
    if (compat.flags & static_cast<uint32_t>(fuse::INIT_EXT)) {
        auto ext = r.read_obj<fuse::InitInExt>();
        flags2 = ext.flags2;
    }

    // Version check
    if (compat.major < fuse::KERNEL_VERSION) {
        fprintf(stderr, "fuse: unsupported protocol version: %u.%u\n",
                compat.major, compat.minor);
        return reply_error(w, hdr.unique, EPROTO);
    }

    if (compat.major > fuse::KERNEL_VERSION) {
        // Unknown major: reply with our version only
        fuse::InitOut out{};
        out.major = fuse::KERNEL_VERSION;
        out.minor = fuse::KERNEL_MINOR_VERSION;
        return reply_ok(w, hdr.unique, &out, sizeof(out));
    }

    if (compat.minor < fuse::MIN_KERNEL_MINOR_VERSION) {
        fprintf(stderr, "fuse: unsupported protocol minor version: %u.%u (need >= 7.%u)\n",
                compat.major, compat.minor, fuse::MIN_KERNEL_MINOR_VERSION);
        return reply_error(w, hdr.unique, EPROTO);
    }

    uint64_t capable = (static_cast<uint64_t>(flags2) << 32) |
                       static_cast<uint64_t>(compat.flags);

    constexpr uint64_t supported =
        fuse::ASYNC_READ | fuse::PARALLEL_DIROPS | fuse::BIG_WRITES |
        fuse::AUTO_INVAL_DATA | fuse::ASYNC_DIO | fuse::HAS_IOCTL_DIR |
        fuse::ATOMIC_O_TRUNC | fuse::MAX_PAGES | fuse::SUBMOUNTS |
        fuse::INIT_EXT | fuse::CREATE_SUPP_GROUP | fuse::ALLOW_IDMAP;

    uint64_t want = fs_->init(capable);
    uint64_t enabled = capable & (want | supported);
    options_.store(enabled, std::memory_order_relaxed);

    fuse::InitOut out{};
    out.major                = fuse::KERNEL_VERSION;
    out.minor                = fuse::KERNEL_MINOR_VERSION;
    out.max_readahead        = compat.max_readahead;
    out.flags                = static_cast<uint32_t>(enabled & 0xFFFFFFFF);
    out.max_background       = 65535;
    out.congestion_threshold = 49151;
    out.max_write            = fuse::MAX_BUFFER_SIZE;
    out.time_gran            = 1;
    out.max_pages            = static_cast<uint16_t>(
        (fuse::MAX_BUFFER_SIZE + getpagesize() - 1) / getpagesize());
    out.map_alignment        = 0;
    out.flags2               = static_cast<uint32_t>((enabled >> 32) & 0xFFFFFFFF);

    return reply_ok(w, hdr.unique, &out, sizeof(out));
}

// ---------------------------------------------------------------------------
// do_lookup
// ---------------------------------------------------------------------------

size_t Server::do_lookup(const fuse::InHeader& hdr, Reader& r, Writer& w) {
    size_t name_len = hdr.len - sizeof(fuse::InHeader);
    std::vector<uint8_t> buf(name_len);
    r.read_exact(buf.data(), name_len);

    // Name is null-terminated in the buffer
    const char* name = reinterpret_cast<const char*>(buf.data());
    auto ctx = make_context(hdr);
    Entry entry = fs_->lookup(ctx, hdr.nodeid, name);
    auto out = entry_to_out(entry);
    return reply_ok(w, hdr.unique, &out, sizeof(out));
}

// ---------------------------------------------------------------------------
// do_forget (no reply)
// ---------------------------------------------------------------------------

size_t Server::do_forget(const fuse::InHeader& hdr, Reader& r) {
    auto in = r.read_obj<fuse::ForgetIn>();
    auto ctx = make_context(hdr);
    fs_->forget(ctx, hdr.nodeid, in.nlookup);
    return 0;
}

// ---------------------------------------------------------------------------
// do_getattr
// ---------------------------------------------------------------------------

size_t Server::do_getattr(const fuse::InHeader& hdr, Reader& r, Writer& w) {
    auto in = r.read_obj<fuse::GetattrIn>();
    auto ctx = make_context(hdr);

    std::optional<Handle> handle;
    if (in.flags & fuse::GETATTR_FH)
        handle = static_cast<Handle>(in.fh);

    auto [st, timeout] = fs_->getattr(ctx, hdr.nodeid, handle);

    fuse::AttrOut out{};
    auto ns = timeout.count();
    out.attr_valid      = static_cast<uint64_t>(ns / 1000000000LL);
    out.attr_valid_nsec = static_cast<uint32_t>(ns % 1000000000LL);
    out.attr            = stat_to_attr(st);

    return reply_ok(w, hdr.unique, &out, sizeof(out));
}

// ---------------------------------------------------------------------------
// do_setattr
// ---------------------------------------------------------------------------

size_t Server::do_setattr(const fuse::InHeader& hdr, Reader& r, Writer& w) {
    auto in = r.read_obj<fuse::SetattrIn>();
    auto ctx = make_context(hdr);

    std::optional<Handle> handle;
    if (in.valid & fuse::FATTR_FH)
        handle = static_cast<Handle>(in.fh);

    struct stat st = setattr_in_to_stat(in);
    auto [result_st, timeout] = fs_->setattr(ctx, hdr.nodeid, st, handle, in.valid);

    fuse::AttrOut out{};
    auto ns = timeout.count();
    out.attr_valid      = static_cast<uint64_t>(ns / 1000000000LL);
    out.attr_valid_nsec = static_cast<uint32_t>(ns % 1000000000LL);
    out.attr            = stat_to_attr(result_st);

    return reply_ok(w, hdr.unique, &out, sizeof(out));
}

// ---------------------------------------------------------------------------
// do_readlink
// ---------------------------------------------------------------------------

size_t Server::do_readlink(const fuse::InHeader& hdr, Writer& w) {
    auto ctx = make_context(hdr);
    auto link = fs_->readlink(ctx, hdr.nodeid);
    return reply_ok(w, hdr.unique, link.data(), link.size());
}

// ---------------------------------------------------------------------------
// do_symlink
// ---------------------------------------------------------------------------

size_t Server::do_symlink(const fuse::InHeader& hdr, Reader& r, Writer& w) {
    // Symlink request body: name\0linkname\0[extensions]
    size_t body_len = hdr.len - sizeof(fuse::InHeader);
    std::vector<uint8_t> buf(body_len);
    r.read_exact(buf.data(), body_len);

    const char* name = reinterpret_cast<const char*>(buf.data());
    size_t name_len = std::strlen(name);
    const char* linkname = reinterpret_cast<const char*>(buf.data() + name_len + 1);

    size_t linkname_len = std::strlen(linkname);
    size_t ext_skip = name_len + 1 + linkname_len + 1;
    Extensions ext = get_extensions(ext_skip, buf.data(), body_len);

    auto ctx = make_context(hdr);
    Entry entry = fs_->symlink(ctx, linkname, hdr.nodeid, name, ext);
    auto out = entry_to_out(entry);
    return reply_ok(w, hdr.unique, &out, sizeof(out));
}

// ---------------------------------------------------------------------------
// do_mknod
// ---------------------------------------------------------------------------

size_t Server::do_mknod(const fuse::InHeader& hdr, Reader& r, Writer& w) {
    auto in = r.read_obj<fuse::MknodIn>();

    size_t remaining = hdr.len - sizeof(fuse::InHeader) - sizeof(fuse::MknodIn);
    std::vector<uint8_t> buf(remaining);
    r.read_exact(buf.data(), remaining);

    const char* name = reinterpret_cast<const char*>(buf.data());
    size_t name_len = std::strlen(name);
    Extensions ext = get_extensions(name_len + 1, buf.data(), remaining);

    auto ctx = make_context(hdr);
    Entry entry = fs_->mknod(ctx, hdr.nodeid, name, in.mode, in.rdev, in.umask, ext);
    auto out = entry_to_out(entry);
    return reply_ok(w, hdr.unique, &out, sizeof(out));
}

// ---------------------------------------------------------------------------
// do_mkdir
// ---------------------------------------------------------------------------

size_t Server::do_mkdir(const fuse::InHeader& hdr, Reader& r, Writer& w) {
    auto in = r.read_obj<fuse::MkdirIn>();

    size_t remaining = hdr.len - sizeof(fuse::InHeader) - sizeof(fuse::MkdirIn);
    std::vector<uint8_t> buf(remaining);
    r.read_exact(buf.data(), remaining);

    const char* name = reinterpret_cast<const char*>(buf.data());
    size_t name_len = std::strlen(name);
    Extensions ext = get_extensions(name_len + 1, buf.data(), remaining);

    auto ctx = make_context(hdr);
    Entry entry = fs_->mkdir(ctx, hdr.nodeid, name, in.mode, in.umask, ext);
    auto out = entry_to_out(entry);
    return reply_ok(w, hdr.unique, &out, sizeof(out));
}

// ---------------------------------------------------------------------------
// do_unlink
// ---------------------------------------------------------------------------

size_t Server::do_unlink(const fuse::InHeader& hdr, Reader& r, Writer& w) {
    size_t name_len = hdr.len - sizeof(fuse::InHeader);
    std::vector<uint8_t> buf(name_len);
    r.read_exact(buf.data(), name_len);

    const char* name = reinterpret_cast<const char*>(buf.data());
    auto ctx = make_context(hdr);
    fs_->unlink(ctx, hdr.nodeid, name);
    return reply_ok(w, hdr.unique);
}

// ---------------------------------------------------------------------------
// do_rmdir
// ---------------------------------------------------------------------------

size_t Server::do_rmdir(const fuse::InHeader& hdr, Reader& r, Writer& w) {
    size_t name_len = hdr.len - sizeof(fuse::InHeader);
    std::vector<uint8_t> buf(name_len);
    r.read_exact(buf.data(), name_len);

    const char* name = reinterpret_cast<const char*>(buf.data());
    auto ctx = make_context(hdr);
    fs_->rmdir(ctx, hdr.nodeid, name);
    return reply_ok(w, hdr.unique);
}

// ---------------------------------------------------------------------------
// do_rename (old-style, flags=0)
// ---------------------------------------------------------------------------

size_t Server::do_rename(const fuse::InHeader& hdr, Reader& r, Writer& w) {
    auto in = r.read_obj<fuse::RenameIn>();

    size_t remaining = hdr.len - sizeof(fuse::InHeader) - sizeof(fuse::RenameIn);
    std::vector<uint8_t> buf(remaining);
    r.read_exact(buf.data(), remaining);

    // Body: oldname\0newname\0
    const char* oldname = reinterpret_cast<const char*>(buf.data());
    size_t oldname_len = std::strlen(oldname);
    const char* newname = reinterpret_cast<const char*>(buf.data() + oldname_len + 1);

    auto ctx = make_context(hdr);
    fs_->rename(ctx, hdr.nodeid, oldname, in.newdir, newname, 0);
    return reply_ok(w, hdr.unique);
}

// ---------------------------------------------------------------------------
// do_rename2 (with flags)
// ---------------------------------------------------------------------------

size_t Server::do_rename2(const fuse::InHeader& hdr, Reader& r, Writer& w) {
    auto in = r.read_obj<fuse::Rename2In>();

    size_t remaining = hdr.len - sizeof(fuse::InHeader) - sizeof(fuse::Rename2In);
    std::vector<uint8_t> buf(remaining);
    r.read_exact(buf.data(), remaining);

    const char* oldname = reinterpret_cast<const char*>(buf.data());
    size_t oldname_len = std::strlen(oldname);
    const char* newname = reinterpret_cast<const char*>(buf.data() + oldname_len + 1);

    auto ctx = make_context(hdr);
    fs_->rename(ctx, hdr.nodeid, oldname, in.newdir, newname, in.flags);
    return reply_ok(w, hdr.unique);
}

// ---------------------------------------------------------------------------
// do_link
// ---------------------------------------------------------------------------

size_t Server::do_link(const fuse::InHeader& hdr, Reader& r, Writer& w) {
    auto in = r.read_obj<fuse::LinkIn>();

    size_t remaining = hdr.len - sizeof(fuse::InHeader) - sizeof(fuse::LinkIn);
    std::vector<uint8_t> buf(remaining);
    r.read_exact(buf.data(), remaining);

    const char* newname = reinterpret_cast<const char*>(buf.data());
    auto ctx = make_context(hdr);
    Entry entry = fs_->link(ctx, in.oldnodeid, hdr.nodeid, newname);
    auto out = entry_to_out(entry);
    return reply_ok(w, hdr.unique, &out, sizeof(out));
}

// ---------------------------------------------------------------------------
// do_open
// ---------------------------------------------------------------------------

size_t Server::do_open(const fuse::InHeader& hdr, Reader& r, Writer& w) {
    auto in = r.read_obj<fuse::OpenIn>();
    auto ctx = make_context(hdr);

    bool kill_priv = (in.open_flags & fuse::OPEN_KILL_SUIDGID) != 0;
    auto [handle, open_flags] = fs_->open(ctx, hdr.nodeid, kill_priv, in.flags);

    fuse::OpenOut out{};
    out.fh          = handle.value_or(0);
    out.open_flags  = open_flags;
    out.passthrough = 0;

    return reply_ok(w, hdr.unique, &out, sizeof(out));
}

// ---------------------------------------------------------------------------
// do_read
// ---------------------------------------------------------------------------

size_t Server::do_read(const fuse::InHeader& hdr, Reader& r, Writer& w) {
    auto in = r.read_obj<fuse::ReadIn>();
    auto ctx = make_context(hdr);

    std::optional<uint64_t> lock_owner;
    if (in.read_flags & fuse::READ_LOCKOWNER)
        lock_owner = static_cast<uint64_t>(in.lock_owner);

    // Split writer: reserve space for OutHeader, rest for data
    auto data_writer = w.split_at(sizeof(fuse::OutHeader));
    WriterZeroCopy zcw(data_writer);

    ssize_t count = fs_->read(ctx, hdr.nodeid, in.fh, zcw, in.size,
                               in.offset, lock_owner, in.flags);

    // Write the OutHeader into the reserved space
    fuse::OutHeader oh{};
    oh.len    = static_cast<uint32_t>(sizeof(oh) + count);
    oh.error  = 0;
    oh.unique = hdr.unique;
    w.write_obj(oh);

    return oh.len;
}

// ---------------------------------------------------------------------------
// do_write
// ---------------------------------------------------------------------------

size_t Server::do_write(const fuse::InHeader& hdr, Reader& r, Writer& w) {
    auto in = r.read_obj<fuse::WriteIn>();
    auto ctx = make_context(hdr);

    std::optional<uint64_t> lock_owner;
    if (in.write_flags & fuse::WRITE_LOCKOWNER)
        lock_owner = static_cast<uint64_t>(in.lock_owner);

    bool delayed_write = (in.write_flags & fuse::WRITE_CACHE) != 0;
    bool kill_priv = (in.write_flags & fuse::WRITE_KILL_PRIV) != 0;

    ReaderZeroCopy zcr(r);
    ssize_t count = fs_->write(ctx, hdr.nodeid, in.fh, zcr, in.size,
                                in.offset, lock_owner, delayed_write,
                                kill_priv, in.flags);

    fuse::WriteOut out{};
    out.size    = static_cast<uint32_t>(count);
    out.padding = 0;
    return reply_ok(w, hdr.unique, &out, sizeof(out));
}

// ---------------------------------------------------------------------------
// do_statfs
// ---------------------------------------------------------------------------

size_t Server::do_statfs(const fuse::InHeader& hdr, Writer& w) {
    auto ctx = make_context(hdr);
    struct statvfs vfs = fs_->statfs(ctx, hdr.nodeid);

    fuse::StatfsOut out{};
    out.st = statvfs_to_kstatfs(vfs);
    return reply_ok(w, hdr.unique, &out, sizeof(out));
}

// ---------------------------------------------------------------------------
// do_release
// ---------------------------------------------------------------------------

size_t Server::do_release(const fuse::InHeader& hdr, Reader& r, Writer& w) {
    auto in = r.read_obj<fuse::ReleaseIn>();
    auto ctx = make_context(hdr);

    bool flush = (in.release_flags & fuse::RELEASE_FLUSH) != 0;
    bool flock_release = (in.release_flags & fuse::RELEASE_FLOCK_UNLOCK) != 0;
    std::optional<uint64_t> lock_owner;
    if (in.lock_owner != 0)
        lock_owner = static_cast<uint64_t>(in.lock_owner);

    fs_->release(ctx, hdr.nodeid, in.flags, in.fh, flush, flock_release, lock_owner);
    return reply_ok(w, hdr.unique);
}

// ---------------------------------------------------------------------------
// do_fsync
// ---------------------------------------------------------------------------

size_t Server::do_fsync(const fuse::InHeader& hdr, Reader& r, Writer& w) {
    auto in = r.read_obj<fuse::FsyncIn>();
    auto ctx = make_context(hdr);
    bool datasync = (in.fsync_flags & fuse::FSYNC_FDATASYNC) != 0;
    fs_->fsync(ctx, hdr.nodeid, datasync, in.fh);
    return reply_ok(w, hdr.unique);
}

// ---------------------------------------------------------------------------
// do_setxattr
// ---------------------------------------------------------------------------

size_t Server::do_setxattr(const fuse::InHeader& hdr, Reader& r, Writer& w) {
    auto ctx = make_context(hdr);
    uint64_t opts = options_.load(std::memory_order_relaxed);

    uint32_t size, flags, setxattr_flags;
    size_t struct_size;

    if (opts & fuse::SETXATTR_EXT) {
        auto in = r.read_obj<fuse::SetxattrIn>();
        size = in.size;
        flags = in.flags;
        setxattr_flags = in.setxattr_flags;
        struct_size = sizeof(fuse::SetxattrIn);
    } else {
        auto in = r.read_obj<fuse::SetxattrInCompat>();
        size = in.size;
        flags = in.flags;
        setxattr_flags = 0;
        struct_size = sizeof(fuse::SetxattrInCompat);
    }

    size_t remaining = hdr.len - sizeof(fuse::InHeader) - struct_size;
    std::vector<uint8_t> buf(remaining);
    r.read_exact(buf.data(), remaining);

    // Body: name\0value
    const char* name = reinterpret_cast<const char*>(buf.data());
    size_t name_len = std::strlen(name);
    const uint8_t* value = buf.data() + name_len + 1;
    size_t value_len = remaining - name_len - 1;

    if (value_len < size) {
        return reply_error(w, hdr.unique, EINVAL);
    }

    fs_->setxattr(ctx, hdr.nodeid, name, value, size, flags, setxattr_flags);
    return reply_ok(w, hdr.unique);
}

// ---------------------------------------------------------------------------
// do_getxattr
// ---------------------------------------------------------------------------

size_t Server::do_getxattr(const fuse::InHeader& hdr, Reader& r, Writer& w) {
    auto in = r.read_obj<fuse::GetxattrIn>();

    size_t remaining = hdr.len - sizeof(fuse::InHeader) - sizeof(fuse::GetxattrIn);
    std::vector<uint8_t> buf(remaining);
    r.read_exact(buf.data(), remaining);

    const char* name = reinterpret_cast<const char*>(buf.data());
    auto ctx = make_context(hdr);
    auto reply = fs_->getxattr(ctx, hdr.nodeid, name, in.size);

    if (reply.type == GetxattrReply::Value) {
        return reply_ok(w, hdr.unique, reply.value.data(), reply.value.size());
    } else {
        fuse::GetxattrOut out{};
        out.size = reply.count;
        return reply_ok(w, hdr.unique, &out, sizeof(out));
    }
}

// ---------------------------------------------------------------------------
// do_listxattr
// ---------------------------------------------------------------------------

size_t Server::do_listxattr(const fuse::InHeader& hdr, Reader& r, Writer& w) {
    auto in = r.read_obj<fuse::GetxattrIn>();
    auto ctx = make_context(hdr);
    auto reply = fs_->listxattr(ctx, hdr.nodeid, in.size);

    if (reply.type == ListxattrReply::Names) {
        return reply_ok(w, hdr.unique, reply.names.data(), reply.names.size());
    } else {
        fuse::GetxattrOut out{};
        out.size = reply.count;
        return reply_ok(w, hdr.unique, &out, sizeof(out));
    }
}

// ---------------------------------------------------------------------------
// do_removexattr
// ---------------------------------------------------------------------------

size_t Server::do_removexattr(const fuse::InHeader& hdr, Reader& r, Writer& w) {
    size_t name_len = hdr.len - sizeof(fuse::InHeader);
    std::vector<uint8_t> buf(name_len);
    r.read_exact(buf.data(), name_len);

    const char* name = reinterpret_cast<const char*>(buf.data());
    auto ctx = make_context(hdr);
    fs_->removexattr(ctx, hdr.nodeid, name);
    return reply_ok(w, hdr.unique);
}

// ---------------------------------------------------------------------------
// do_flush
// ---------------------------------------------------------------------------

size_t Server::do_flush(const fuse::InHeader& hdr, Reader& r, Writer& w) {
    auto in = r.read_obj<fuse::FlushIn>();
    auto ctx = make_context(hdr);
    fs_->flush(ctx, hdr.nodeid, in.fh, in.lock_owner);
    return reply_ok(w, hdr.unique);
}

// ---------------------------------------------------------------------------
// do_opendir
// ---------------------------------------------------------------------------

size_t Server::do_opendir(const fuse::InHeader& hdr, Reader& r, Writer& w) {
    auto in = r.read_obj<fuse::OpenIn>();
    auto ctx = make_context(hdr);
    auto [handle, open_flags] = fs_->opendir(ctx, hdr.nodeid, in.flags);

    fuse::OpenOut out{};
    out.fh          = handle.value_or(0);
    out.open_flags  = open_flags;
    out.passthrough = 0;

    return reply_ok(w, hdr.unique, &out, sizeof(out));
}

// ---------------------------------------------------------------------------
// do_readdir
// ---------------------------------------------------------------------------

size_t Server::do_readdir(const fuse::InHeader& hdr, Reader& r, Writer& w) {
    auto in = r.read_obj<fuse::ReadIn>();
    auto ctx = make_context(hdr);

    auto iter = fs_->readdir(ctx, hdr.nodeid, in.fh, in.size, in.offset);

    // Split writer: OutHeader first, then dirent data
    auto data_writer = w.split_at(sizeof(fuse::OutHeader));

    size_t data_len = 0;
    size_t max_size = in.size;
    DirEntry de;

    while (iter && iter->next(de)) {
        size_t written = add_dirent(data_writer, max_size - data_len, de, nullptr);
        if (written == 0)
            break;
        data_len += written;
    }

    // Write OutHeader into the reserved space
    fuse::OutHeader oh{};
    oh.len    = static_cast<uint32_t>(sizeof(oh) + data_len);
    oh.error  = 0;
    oh.unique = hdr.unique;
    w.write_obj(oh);

    return oh.len;
}

// ---------------------------------------------------------------------------
// do_readdirplus
// ---------------------------------------------------------------------------

size_t Server::do_readdirplus(const fuse::InHeader& hdr, Reader& r, Writer& w) {
    auto in = r.read_obj<fuse::ReadIn>();
    auto ctx = make_context(hdr);

    auto iter = fs_->readdirplus(ctx, hdr.nodeid, in.fh, in.size, in.offset);

    auto data_writer = w.split_at(sizeof(fuse::OutHeader));

    size_t data_len = 0;
    size_t max_size = in.size;
    DirEntry de;

    while (iter && iter->next(de)) {
        // For "." and "..", write a zeroed EntryOut (nodeid=0 tells
        // the kernel there is no lookup result for this entry).
        if (de.name == CURRENT_DIR_CSTR || de.name == PARENT_DIR_CSTR) {
            fuse::EntryOut dummy_entry{};
            size_t written = add_dirent(data_writer, max_size - data_len, de, &dummy_entry);
            if (written == 0)
                break;
            data_len += written;
            continue;
        }

        // Attempt lookup for this entry
        try {
            Entry entry = fs_->lookup(ctx, hdr.nodeid, de.name.data());
            auto entry_out = entry_to_out(entry);

            size_t written = add_dirent(data_writer, max_size - data_len,
                                         de, &entry_out);
            if (written == 0) {
                // No space for this entry after lookup; undo the lookup
                fs_->forget(ctx, entry.inode, 1);
                break;
            }
            data_len += written;
        } catch (const std::system_error&) {
            // Lookup failed, skip this entry
            continue;
        }
    }

    fuse::OutHeader oh{};
    oh.len    = static_cast<uint32_t>(sizeof(oh) + data_len);
    oh.error  = 0;
    oh.unique = hdr.unique;
    w.write_obj(oh);

    return oh.len;
}

// ---------------------------------------------------------------------------
// do_releasedir
// ---------------------------------------------------------------------------

size_t Server::do_releasedir(const fuse::InHeader& hdr, Reader& r, Writer& w) {
    auto in = r.read_obj<fuse::ReleaseIn>();
    auto ctx = make_context(hdr);
    fs_->releasedir(ctx, hdr.nodeid, in.flags, in.fh);
    return reply_ok(w, hdr.unique);
}

// ---------------------------------------------------------------------------
// do_fsyncdir
// ---------------------------------------------------------------------------

size_t Server::do_fsyncdir(const fuse::InHeader& hdr, Reader& r, Writer& w) {
    auto in = r.read_obj<fuse::FsyncIn>();
    auto ctx = make_context(hdr);
    bool datasync = (in.fsync_flags & fuse::FSYNC_FDATASYNC) != 0;
    fs_->fsyncdir(ctx, hdr.nodeid, datasync, in.fh);
    return reply_ok(w, hdr.unique);
}

// ---------------------------------------------------------------------------
// do_access
// ---------------------------------------------------------------------------

size_t Server::do_access(const fuse::InHeader& hdr, Reader& r, Writer& w) {
    auto in = r.read_obj<fuse::AccessIn>();
    auto ctx = make_context(hdr);
    fs_->access(ctx, hdr.nodeid, in.mask);
    return reply_ok(w, hdr.unique);
}

// ---------------------------------------------------------------------------
// do_create
// ---------------------------------------------------------------------------

size_t Server::do_create(const fuse::InHeader& hdr, Reader& r, Writer& w) {
    auto in = r.read_obj<fuse::CreateIn>();

    size_t remaining = hdr.len - sizeof(fuse::InHeader) - sizeof(fuse::CreateIn);
    std::vector<uint8_t> buf(remaining);
    r.read_exact(buf.data(), remaining);

    const char* name = reinterpret_cast<const char*>(buf.data());
    size_t name_len = std::strlen(name);
    Extensions ext = get_extensions(name_len + 1, buf.data(), remaining);

    auto ctx = make_context(hdr);
    bool kill_priv = (in.open_flags & fuse::OPEN_KILL_SUIDGID) != 0;
    auto [entry, handle, open_flags] =
        fs_->create(ctx, hdr.nodeid, name, in.mode, kill_priv,
                     in.flags, in.umask, ext);

    auto entry_out = entry_to_out(entry);
    fuse::OpenOut open_out{};
    open_out.fh          = handle.value_or(0);
    open_out.open_flags  = open_flags;
    open_out.passthrough = 0;

    // Reply with EntryOut + OpenOut concatenated
    return reply_ok(w, hdr.unique, &entry_out, sizeof(entry_out),
                     &open_out, sizeof(open_out));
}

// ---------------------------------------------------------------------------
// do_batch_forget (no reply)
// ---------------------------------------------------------------------------

size_t Server::do_batch_forget(const fuse::InHeader& hdr, Reader& r, Writer& /*w*/) {
    auto in = r.read_obj<fuse::BatchForgetIn>();
    auto ctx = make_context(hdr);

    std::vector<std::pair<Inode, uint64_t>> requests;
    requests.reserve(in.count);
    for (uint32_t i = 0; i < in.count; ++i) {
        auto one = r.read_obj<fuse::ForgetOne>();
        requests.emplace_back(static_cast<Inode>(one.nodeid),
                              static_cast<uint64_t>(one.nlookup));
    }

    fs_->batch_forget(ctx, requests);
    return 0;
}

// ---------------------------------------------------------------------------
// do_fallocate
// ---------------------------------------------------------------------------

size_t Server::do_fallocate(const fuse::InHeader& hdr, Reader& r, Writer& w) {
    auto in = r.read_obj<fuse::FallocateIn>();
    auto ctx = make_context(hdr);
    fs_->fallocate(ctx, hdr.nodeid, in.fh, in.mode, in.offset, in.length);
    return reply_ok(w, hdr.unique);
}

// ---------------------------------------------------------------------------
// do_lseek
// ---------------------------------------------------------------------------

size_t Server::do_lseek(const fuse::InHeader& hdr, Reader& r, Writer& w) {
    auto in = r.read_obj<fuse::LseekIn>();
    auto ctx = make_context(hdr);
    uint64_t offset = fs_->lseek(ctx, hdr.nodeid, in.fh, in.offset, in.whence);

    fuse::LseekOut out{};
    out.offset = offset;
    return reply_ok(w, hdr.unique, &out, sizeof(out));
}

// ---------------------------------------------------------------------------
// do_copyfilerange
// ---------------------------------------------------------------------------

size_t Server::do_copyfilerange(const fuse::InHeader& hdr, Reader& r, Writer& w) {
    auto in = r.read_obj<fuse::CopyfilerangeIn>();
    auto ctx = make_context(hdr);

    ssize_t count = fs_->copy_file_range(
        ctx, hdr.nodeid, in.fh_in, in.off_in,
        in.nodeid_out, in.fh_out, in.off_out,
        in.len, in.flags);

    fuse::WriteOut out{};
    out.size    = static_cast<uint32_t>(count);
    out.padding = 0;
    return reply_ok(w, hdr.unique, &out, sizeof(out));
}

// ---------------------------------------------------------------------------
// do_syncfs
// ---------------------------------------------------------------------------

size_t Server::do_syncfs(const fuse::InHeader& hdr, Writer& w) {
    auto ctx = make_context(hdr);
    fs_->syncfs(ctx, hdr.nodeid);
    return reply_ok(w, hdr.unique);
}

}  // namespace virtiofsd
