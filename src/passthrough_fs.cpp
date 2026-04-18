#include "virtiofsd/passthrough_fs.h"

#include <algorithm>
#include <cassert>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/falloc.h>
#include <linux/fs.h>
#include <sstream>
#include <stdexcept>
#include <string>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/xattr.h>
#include <unistd.h>

namespace virtiofsd {

// ===========================================================================
// Utility / helpers
// ===========================================================================

namespace {

/// Throw std::system_error for the current errno value.
[[noreturn]] void throw_errno(const char* msg = "") {
    throw std::system_error(errno, std::system_category(), msg);
}

/// Throw std::system_error for an explicit error code.
[[noreturn]] void throw_error(int err, const char* msg = "") {
    throw std::system_error(err, std::system_category(), msg);
}

/// Build /proc/self/fd/<n> as a string.
std::string proc_fd_path(int proc_self_fd, int fd) {
    return std::to_string(fd);
}

/// Build /proc/self/fd/<n> as an absolute path (for rare cases).
std::string proc_fd_abs_path(int fd) {
    return "/proc/self/fd/" + std::to_string(fd);
}

/// Convert struct statx → struct stat (or just use fstatat).
void fstat_fd(int fd, struct stat& st) {
    if (::fstatat(fd, "", &st, AT_EMPTY_PATH) != 0)
        throw_errno("fstatat");
}

/// Whether an inode mode is "safe" for direct fd-based xattr operations.
bool is_safe_inode(uint32_t mode) {
    return S_ISREG(mode) || S_ISDIR(mode);
}

/// Create an InodeData that is otherwise not default-constructible
/// because its opener variant's first alternative (GuestFile) has no
/// default constructor.
std::shared_ptr<InodeData> make_inode_data(
    Inode inode, FileOrHandle foh,
    std::variant<std::error_code, GuestFile, OpenableFileHandle> opener,
    uint64_t refcount, InodeIds ids, uint32_t mode) {
    // Allocate raw memory and placement-construct each member.
    void* mem = ::operator new(sizeof(InodeData));
    auto* p = static_cast<InodeData*>(mem);
    new (&p->inode) Inode(inode);
    new (&p->file_or_handle) FileOrHandle(foh);
    new (&p->opener) decltype(InodeData::opener)(std::move(opener));
    new (&p->refcount) std::atomic<uint64_t>(refcount);
    new (&p->ids) InodeIds(ids);
    new (&p->mode) uint32_t(mode);
    new (&p->migration_mutex) std::mutex();
    new (&p->migration_info) std::optional<InodeMigrationInfo>(std::nullopt);
    return std::shared_ptr<InodeData>(p);
}

} // anonymous namespace

// ===========================================================================
// HandleData
// ===========================================================================

int HandleData::get_file_fd() const {
    if (auto* vf = std::get_if<std::shared_ptr<ValidFile>>(&file_or_error)) {
        return (*vf)->file.fd();
    }
    auto& ec = std::get<std::error_code>(file_or_error);
    throw std::system_error(ec, "handle has no valid file");
}

// ===========================================================================
// ScopedWorkingDirectory
// ===========================================================================

ScopedWorkingDirectory::ScopedWorkingDirectory(int new_dir_fd) {
    // Save current working directory as an O_PATH fd
    saved_fd_ = ::open(".", O_PATH | O_CLOEXEC);
    if (saved_fd_ < 0)
        throw_errno("open CWD");
    oslib::do_fchdir(new_dir_fd);
}

ScopedWorkingDirectory::~ScopedWorkingDirectory() {
    if (saved_fd_ >= 0) {
        // Best-effort restore
        ::fchdir(saved_fd_);
        ::close(saved_fd_);
    }
}

// ===========================================================================
// PassthroughFs — Constructor & Destructor
// ===========================================================================

PassthroughFs::PassthroughFs(PassthroughConfig cfg)
    : cfg_(std::move(cfg)) {
    // Probe kernel features
    os_facts_ = oslib::detect_os_facts();

    // Open /proc/self/fd — we use this extensively
    proc_self_fd_ = ::open("/proc/self/fd", O_PATH | O_CLOEXEC);
    if (proc_self_fd_ < 0)
        throw_errno("open /proc/self/fd");

    // Create guest fd semaphore (generous limit)
    fd_semaphore_ = std::make_shared<GuestFdSemaphore>(1u << 20);

    // Parse ID maps
    uid_map_ = cfg_.uid_map_rules.empty()
                   ? UidMap::empty()
                   : UidMap::parse(cfg_.uid_map_rules);
    gid_map_ = cfg_.gid_map_rules.empty()
                   ? GidMap::empty()
                   : GidMap::parse(cfg_.gid_map_rules);

    // Parse xattr map
    if (!cfg_.xattr_map_rules.empty()) {
        xattr_map_ = XattrMap::parse(cfg_.xattr_map_rules);
    }

    // Set up mount fds for file-handle based inode tracking
    if (cfg_.inode_file_handles != InodeFileHandlesMode::Never) {
        int mountinfo_fd =
            ::open("/proc/self/mountinfo", O_RDONLY | O_CLOEXEC);
        if (mountinfo_fd < 0)
            throw_errno("open mountinfo");
        mount_fds_ = std::make_shared<MountFds>(mountinfo_fd, std::nullopt);
    }

    // Open the source directory
    int source_fd = ::open(cfg_.source.c_str(),
                           O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (source_fd < 0)
        throw_errno("open source directory");

    // Stat the source directory
    struct stat root_st {};
    fstat_fd(source_fd, root_st);

    // Create root InodeData (inode = FUSE_ROOT_ID = 1)
    auto root_file = fd_semaphore_->allocate(source_fd);
    InodeIds root_ids;
    root_ids.ino = root_st.st_ino;
    root_ids.dev = root_st.st_dev;
    auto root_data = make_inode_data(
        fuse::ROOT_ID, FileOrHandle::File, std::move(root_file),
        2 /* permanent refcount */, root_ids, root_st.st_mode);

    // Optionally obtain a file handle for the root
    FileHandle* root_handle_ptr = nullptr;
    std::optional<FileHandle> root_fh;
    if (cfg_.inode_file_handles != InodeFileHandlesMode::Never) {
        root_fh = FileHandle::from_fd(source_fd);
        if (root_fh) {
            root_data->ids.mnt_id = root_fh->mnt_id;
            root_handle_ptr = &*root_fh;
        }
    }

    inodes_.get_or_insert(fuse::ROOT_ID, std::move(root_data),
                          root_handle_ptr);
}

PassthroughFs::~PassthroughFs() {
    if (proc_self_fd_ >= 0)
        ::close(proc_self_fd_);
}

// ===========================================================================
// Lifecycle
// ===========================================================================

uint64_t PassthroughFs::init(uint64_t capable) {
    using namespace fuse;

    uint64_t flags = 0;

    // Always set these basic features
    flags |= ATOMIC_O_TRUNC | BIG_WRITES | PARALLEL_DIROPS | MAX_PAGES;

    // Writeback cache
    if (cfg_.writeback && (capable & WRITEBACK_CACHE)) {
        flags |= WRITEBACK_CACHE;
        writeback_.store(true, std::memory_order_relaxed);
    }

    // POSIX ACL support requires POSIX_ACL + DONT_MASK + SETXATTR_EXT together.
    // Fail with EPROTO if the kernel doesn't support all three (matching Rust).
    if (cfg_.posix_acl) {
        uint64_t acl_required = POSIX_ACL | DONT_MASK | SETXATTR_EXT;
        if ((capable & acl_required) != acl_required) {
            throw_error(EPROTO,
                "Cannot enable posix ACLs: kernel missing POSIX_ACL|DONT_MASK|SETXATTR_EXT");
        }
        flags |= acl_required;
        posix_acl_.store(true, std::memory_order_relaxed);
    }

    // killpriv_v2
    if (cfg_.killpriv_v2 && (capable & HANDLE_KILLPRIV_V2)) {
        flags |= HANDLE_KILLPRIV_V2;
        killpriv_v2_.store(true, std::memory_order_relaxed);
    }

    // readdirplus
    if (cfg_.readdirplus && (capable & DO_READDIRPLUS)) {
        flags |= DO_READDIRPLUS | READDIRPLUS_AUTO;
    }

    // Submounts
    if (cfg_.announce_submounts && (capable & SUBMOUNTS)) {
        flags |= SUBMOUNTS;
    }

    // Security context
    if (cfg_.security_label && (capable & SECURITY_CTX)) {
        flags |= SECURITY_CTX;
    }

    // Supplementary groups in create requests
    if (capable & CREATE_SUPP_GROUP) {
        flags |= CREATE_SUPP_GROUP;
    }

    // Extended setxattr
    if (capable & SETXATTR_EXT) {
        flags |= SETXATTR_EXT;
    }

    // Allow mmap on direct I/O files
    if (cfg_.allow_mmap && (capable & DIRECT_IO_ALLOW_MMAP)) {
        flags |= DIRECT_IO_ALLOW_MMAP;
    }

    return flags;
}

void PassthroughFs::destroy() {
    // Nothing to do — handles and inodes are cleaned up on destruction.
}

// ===========================================================================
// Lookup & Forget
// ===========================================================================

Entry PassthroughFs::do_lookup(Inode parent, const char* name) {
    auto parent_data = inodes_.get(parent);
    if (!parent_data)
        throw_error(ENOENT, "parent inode not found");

    int parent_fd = parent_data->get_fd();

    // Open the child with O_PATH | O_NOFOLLOW
    int child_fd =
        oslib::do_open_relative_to(parent_fd, name,
                                   O_PATH | O_NOFOLLOW | O_CLOEXEC,
                                   os_facts_);
    if (child_fd < 0)
        throw_errno("open child");

    // Stat the child
    struct stat child_st {};
    fstat_fd(child_fd, child_st);

    // Clean noatime flag if configured
    // (Nothing to do here; noatime is handled on actual opens)

    // Build InodeIds
    InodeIds ids;
    ids.ino = child_st.st_ino;
    ids.dev = child_st.st_dev;

    // Optionally get file handle
    FileHandle* handle_ptr = nullptr;
    std::optional<FileHandle> fh;
    if (cfg_.inode_file_handles != InodeFileHandlesMode::Never) {
        fh = FileHandle::from_name_at(parent_fd, name);
        if (fh) {
            ids.mnt_id = fh->mnt_id;
            handle_ptr = &*fh;
        } else if (cfg_.inode_file_handles == InodeFileHandlesMode::Mandatory) {
            ::close(child_fd);
            throw_error(EOPNOTSUPP, "name_to_handle_at failed");
        }
    }

    // Check if we already track this inode
    Inode assigned_inode = 0;

    // Try to find by file handle first
    if (handle_ptr) {
        auto existing = inodes_.find_by_handle(*handle_ptr);
        if (existing)
            assigned_inode = *existing;
    }

    // Fall back to find by ids
    if (assigned_inode == 0) {
        auto existing = inodes_.find_by_ids(ids);
        if (existing)
            assigned_inode = *existing;
    }

    if (assigned_inode != 0) {
        // Existing inode — increment refcount, close temporary fd
        ::close(child_fd);
        auto idata = inodes_.get(assigned_inode);
        if (idata) {
            idata->refcount.fetch_add(1, std::memory_order_relaxed);
        }
    } else {
        // New inode — assign next inode number
        assigned_inode =
            next_inode_.fetch_add(1, std::memory_order_relaxed);

        auto child_file = fd_semaphore_->allocate(child_fd);
        auto idata = make_inode_data(
            assigned_inode, FileOrHandle::File, std::move(child_file),
            1 /* refcount */, ids, child_st.st_mode);

        // If we have a file handle AND mount_fds, store an OpenableFileHandle
        if (fh && mount_fds_) {
            auto mfd = mount_fds_->get(fh->mnt_id);
            if (mfd) {
                idata->file_or_handle = FileOrHandle::Handle;
                OpenableFileHandle ofh;
                ofh.handle = *fh;
                ofh.mount_fd = std::move(mfd);
                idata->opener = std::move(ofh);
                // The child_fd was already consumed by the GuestFile above,
                // but we prefer the handle path. The GuestFile will be closed.
            }
        }

        auto inserted =
            inodes_.get_or_insert(assigned_inode, std::move(idata), handle_ptr);
        // If get_or_insert returned an existing entry (race), use it
        if (inserted->inode != assigned_inode) {
            assigned_inode = inserted->inode;
            inserted->refcount.fetch_add(1, std::memory_order_relaxed);
        }
    }

    // Build the entry to return
    Entry entry;
    entry.inode = assigned_inode;
    entry.generation = 0;
    entry.attr = child_st;
    map_stat_ids(entry.attr);
    entry.attr_timeout = cfg_.attr_timeout;
    entry.entry_timeout = cfg_.entry_timeout;
    entry.attr.st_ino = assigned_inode; // present FUSE inode, not host inode

    return entry;
}

Entry PassthroughFs::lookup(const Context& /*ctx*/, Inode parent,
                            const char* name) {
    return do_lookup(parent, name);
}

void PassthroughFs::forget(const Context& /*ctx*/, Inode inode,
                           uint64_t count) {
    inodes_.forget(inode, count);
}

void PassthroughFs::batch_forget(
    const Context& /*ctx*/,
    const std::vector<std::pair<Inode, uint64_t>>& requests) {
    inodes_.forget_many(requests);
}

// ===========================================================================
// Attributes
// ===========================================================================

std::pair<struct stat, Duration> PassthroughFs::do_getattr(Inode inode) {
    auto idata = inodes_.get(inode);
    if (!idata)
        throw_error(ENOENT, "inode not found");

    struct stat st {};
    fstat_fd(idata->get_fd(), st);
    map_stat_ids(st);
    st.st_ino = inode;

    return {st, cfg_.attr_timeout};
}

std::pair<struct stat, Duration> PassthroughFs::getattr(
    const Context& /*ctx*/, Inode inode, std::optional<Handle> /*handle*/) {
    return do_getattr(inode);
}

std::pair<struct stat, Duration> PassthroughFs::setattr(
    const Context& /*ctx*/, Inode inode, const struct stat& attr,
    std::optional<Handle> handle, uint32_t valid) {
    auto idata = inodes_.get(inode);
    if (!idata)
        throw_error(ENOENT, "inode not found");

    int inode_fd = idata->get_fd();

    // SIZE — ftruncate
    if (valid & fuse::FATTR_SIZE) {
        int trunc_fd = -1;
        bool close_fd = false;

        if (handle) {
            auto hd = find_handle(*handle, inode);
            trunc_fd = hd->get_file_fd();
        } else {
            // Need a real (non-O_PATH) fd
            trunc_fd = open_inode_raw(*idata, O_RDWR | O_CLOEXEC);
            close_fd = true;
        }

        // If killpriv_v2, drop FSETID capability during truncate
        std::optional<ScopedCaps> caps_guard;
        if (killpriv_v2_.load(std::memory_order_relaxed) &&
            (valid & fuse::FATTR_KILL_SUIDGID)) {
            caps_guard.emplace(CAP_FSETID);
        }

        if (::ftruncate(trunc_fd, attr.st_size) != 0) {
            int e = errno;
            if (close_fd) ::close(trunc_fd);
            throw_error(e, "ftruncate");
        }
        if (close_fd) ::close(trunc_fd);
    }

    // MODE — fchmod via proc_self_fd
    if (valid & fuse::FATTR_MODE) {
        std::string fd_path = proc_fd_path(proc_self_fd_, inode_fd);
        if (::fchmodat(proc_self_fd_, fd_path.c_str(), attr.st_mode & 07777,
                       0) != 0)
            throw_errno("fchmodat mode");
    }

    // UID / GID — fchownat with AT_EMPTY_PATH
    if ((valid & fuse::FATTR_UID) || (valid & fuse::FATTR_GID)) {
        uid_t new_uid = (valid & fuse::FATTR_UID) ? attr.st_uid : static_cast<uid_t>(-1);
        gid_t new_gid = (valid & fuse::FATTR_GID) ? attr.st_gid : static_cast<gid_t>(-1);

        // Map guest IDs to host IDs
        if (new_uid != static_cast<uid_t>(-1))
            new_uid = map_guest_uid(new_uid).value;
        if (new_gid != static_cast<gid_t>(-1))
            new_gid = map_guest_gid(new_gid).value;

        if (::fchownat(inode_fd, "", new_uid, new_gid,
                       AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW) != 0)
            throw_errno("fchownat");

        // Clear file capabilities on chown
        clear_file_capabilities(inode_fd, true);
    }

    // ATIME / MTIME — utimensat via proc_self_fd
    if ((valid & fuse::FATTR_ATIME) || (valid & fuse::FATTR_MTIME)) {
        struct timespec times[2];
        times[0].tv_sec = 0;
        times[0].tv_nsec = UTIME_OMIT;
        times[1].tv_sec = 0;
        times[1].tv_nsec = UTIME_OMIT;

        if (valid & fuse::FATTR_ATIME) {
            if (valid & fuse::FATTR_ATIME_NOW) {
                times[0].tv_nsec = UTIME_NOW;
            } else {
                times[0] = attr.st_atim;
            }
        }
        if (valid & fuse::FATTR_MTIME) {
            if (valid & fuse::FATTR_MTIME_NOW) {
                times[1].tv_nsec = UTIME_NOW;
            } else {
                times[1] = attr.st_mtim;
            }
        }

        std::string fd_path = proc_fd_path(proc_self_fd_, inode_fd);
        if (::utimensat(proc_self_fd_, fd_path.c_str(), times, 0) != 0)
            throw_errno("utimensat");
    }

    return do_getattr(inode);
}

// ===========================================================================
// Symlinks
// ===========================================================================

std::vector<uint8_t> PassthroughFs::readlink(const Context& /*ctx*/,
                                             Inode inode) {
    auto idata = inodes_.get(inode);
    if (!idata)
        throw_error(ENOENT, "inode not found");

    // Use readlinkat(fd, "") on the O_PATH fd to read the symlink's target
    // content directly. readlink("/proc/self/fd/N") would return the symlink's
    // own path, not its target.
    char buf[PATH_MAX + 1];
    ssize_t len = ::readlinkat(idata->get_fd(), "", buf, sizeof(buf) - 1);
    if (len < 0)
        throw_errno("readlinkat");
    buf[len] = '\0';

    return std::vector<uint8_t>(buf, buf + len + 1); // include null terminator
}

Entry PassthroughFs::symlink(const Context& ctx, const char* linkname,
                             Inode parent, const char* name,
                             const Extensions& ext) {
    auto parent_data = inodes_.get(parent);
    if (!parent_data)
        throw_error(ENOENT, "parent inode not found");

    int parent_fd = parent_data->get_fd();

    {
        auto cred_guard = unix_credentials_guard(ctx, ext);
        std::optional<oslib::ScopedUmask> umask_guard;
        if (posix_acl_.load(std::memory_order_relaxed))
            umask_guard.emplace(0);

        if (::symlinkat(linkname, parent_fd, name) != 0)
            throw_errno("symlinkat");
    }

    do_mknod_mkdir_symlink_secctx(parent_fd, name, ext);

    return do_lookup(parent, name);
}

// ===========================================================================
// Node Creation
// ===========================================================================

Entry PassthroughFs::mknod(const Context& ctx, Inode parent,
                           const char* name, uint32_t mode, uint32_t rdev,
                           uint32_t umask, const Extensions& ext) {
    auto parent_data = inodes_.get(parent);
    if (!parent_data)
        throw_error(ENOENT, "parent inode not found");

    int parent_fd = parent_data->get_fd();

    {
        auto cred_guard = unix_credentials_guard(ctx, ext);
        std::optional<oslib::ScopedUmask> umask_guard;
        if (posix_acl_.load(std::memory_order_relaxed))
            umask_guard.emplace(0);
        else
            umask_guard.emplace(umask);

        if (::mknodat(parent_fd, name, mode, rdev) != 0)
            throw_errno("mknodat");
    }

    do_mknod_mkdir_symlink_secctx(parent_fd, name, ext);

    return do_lookup(parent, name);
}

Entry PassthroughFs::mkdir(const Context& ctx, Inode parent,
                           const char* name, uint32_t mode, uint32_t umask,
                           const Extensions& ext) {
    auto parent_data = inodes_.get(parent);
    if (!parent_data)
        throw_error(ENOENT, "parent inode not found");

    int parent_fd = parent_data->get_fd();

    {
        auto cred_guard = unix_credentials_guard(ctx, ext);
        std::optional<oslib::ScopedUmask> umask_guard;
        if (posix_acl_.load(std::memory_order_relaxed))
            umask_guard.emplace(0);
        else
            umask_guard.emplace(umask);

        if (::mkdirat(parent_fd, name, mode) != 0)
            throw_errno("mkdirat");
    }

    do_mknod_mkdir_symlink_secctx(parent_fd, name, ext);

    return do_lookup(parent, name);
}

std::tuple<Entry, std::optional<Handle>, uint32_t>
PassthroughFs::create(const Context& ctx, Inode parent, const char* name,
                      uint32_t mode, bool kill_priv, uint32_t flags,
                      uint32_t umask, const Extensions& ext) {
    auto parent_data = inodes_.get(parent);
    if (!parent_data)
        throw_error(ENOENT, "parent inode not found");

    int parent_fd = parent_data->get_fd();

    // Adjust flags for writeback mode
    int open_flags = static_cast<int>(flags) & ~O_NOFOLLOW;
    if (writeback_.load(std::memory_order_relaxed)) {
        if ((open_flags & O_ACCMODE) == O_WRONLY)
            open_flags = (open_flags & ~O_ACCMODE) | O_RDWR;
        open_flags &= ~O_APPEND;
        if (!cfg_.allow_direct_io)
            open_flags &= ~O_DIRECT;
    }

    int child_fd;
    {
        auto cred_guard = unix_credentials_guard(ctx, ext);
        std::optional<oslib::ScopedUmask> umask_guard;
        if (posix_acl_.load(std::memory_order_relaxed))
            umask_guard.emplace(0);
        else
            umask_guard.emplace(umask);

        // Drop FSETID if killpriv_v2 and kill_priv requested
        std::optional<ScopedCaps> caps_guard;
        if (killpriv_v2_.load(std::memory_order_relaxed) && kill_priv)
            caps_guard.emplace(CAP_FSETID);

        child_fd = ::openat(parent_fd, name,
                            open_flags | O_CREAT | O_EXCL | O_CLOEXEC,
                            mode);
        if (child_fd < 0)
            throw_errno("openat create");
    }

    // Apply security context
    do_mknod_mkdir_symlink_secctx(parent_fd, name, ext);

    // Lookup the newly created file to get its Entry
    Entry entry = do_lookup(parent, name);

    // Allocate a handle for the open file
    Handle handle_num = allocate_handle();
    auto guest_file = fd_semaphore_->allocate(child_fd);

    auto hd = std::make_shared<HandleData>();
    hd->inode = entry.inode;
    auto vf = std::make_shared<HandleData::ValidFile>(std::move(guest_file));
    hd->file_or_error = std::move(vf);
    insert_handle(handle_num, hd);

    uint32_t open_out_flags = open_flags_for_cache_policy();

    return {entry, handle_num, open_out_flags};
}

void PassthroughFs::unlink(const Context& /*ctx*/, Inode parent,
                           const char* name) {
    auto parent_data = inodes_.get(parent);
    if (!parent_data)
        throw_error(ENOENT, "parent inode not found");

    if (::unlinkat(parent_data->get_fd(), name, 0) != 0)
        throw_errno("unlinkat");
}

void PassthroughFs::rmdir(const Context& /*ctx*/, Inode parent,
                          const char* name) {
    auto parent_data = inodes_.get(parent);
    if (!parent_data)
        throw_error(ENOENT, "parent inode not found");

    if (::unlinkat(parent_data->get_fd(), name, AT_REMOVEDIR) != 0)
        throw_errno("unlinkat rmdir");
}

// ===========================================================================
// Links & Renames
// ===========================================================================

Entry PassthroughFs::link(const Context& /*ctx*/, Inode inode,
                          Inode newparent, const char* newname) {
    auto idata = inodes_.get(inode);
    auto newparent_data = inodes_.get(newparent);
    if (!idata || !newparent_data)
        throw_error(ENOENT, "inode not found");

    // Use /proc/self/fd/<fd> to follow the O_PATH fd for linkat
    std::string src_path = proc_fd_abs_path(idata->get_fd());
    if (::linkat(AT_FDCWD, src_path.c_str(),
                 newparent_data->get_fd(), newname,
                 AT_SYMLINK_FOLLOW) != 0)
        throw_errno("linkat");

    return do_lookup(newparent, newname);
}

void PassthroughFs::rename(const Context& /*ctx*/, Inode olddir,
                           const char* oldname, Inode newdir,
                           const char* newname, uint32_t flags) {
    auto olddir_data = inodes_.get(olddir);
    auto newdir_data = inodes_.get(newdir);
    if (!olddir_data || !newdir_data)
        throw_error(ENOENT, "directory inode not found");

    // Use renameat2 syscall for rename flags (RENAME_NOREPLACE etc.)
    int ret = static_cast<int>(
        ::syscall(SYS_renameat2, olddir_data->get_fd(), oldname,
                  newdir_data->get_fd(), newname,
                  static_cast<unsigned int>(flags)));
    if (ret != 0)
        throw_errno("renameat2");
}

// ===========================================================================
// File I/O — open, read, write, flush, fsync, release, fallocate
// ===========================================================================

GuestFile PassthroughFs::open_inode(Inode inode, int flags) {
    auto idata = inodes_.get(inode);
    if (!idata)
        throw_error(ENOENT, "inode not found");

    // Handle writeback mode quirks
    if (writeback_.load(std::memory_order_relaxed)) {
        if ((flags & O_ACCMODE) == O_WRONLY)
            flags = (flags & ~O_ACCMODE) | O_RDWR;
        flags &= ~O_APPEND;
        if (!cfg_.allow_direct_io)
            flags &= ~O_DIRECT;
    }

    // Clean O_NOATIME if configured
    if (cfg_.clean_noatime)
        flags &= ~O_NOATIME;

    int fd = open_inode_raw(*idata, flags | O_CLOEXEC);
    return fd_semaphore_->allocate(fd);
}

int PassthroughFs::open_inode_raw(const InodeData& inode_data, int flags) {
    // Try opening via the O_PATH fd through /proc/self/fd
    std::string fd_path = proc_fd_abs_path(inode_data.get_fd());
    int fd = ::open(fd_path.c_str(), flags);
    if (fd >= 0)
        return fd;

    // If the inode has an openable file handle, try that
    if (auto* ofh =
            std::get_if<OpenableFileHandle>(&inode_data.opener)) {
        fd = ofh->open(flags);
        if (fd >= 0)
            return fd;
    }

    throw_errno("open inode");
}

std::pair<std::optional<Handle>, uint32_t>
PassthroughFs::open(const Context& /*ctx*/, Inode inode, bool kill_priv,
                    uint32_t flags) {
    // Drop FSETID capability before opening if killpriv_v2 and kill_priv set
    std::optional<ScopedCaps> caps_guard;
    if (killpriv_v2_.load(std::memory_order_relaxed) && kill_priv)
        caps_guard.emplace(CAP_FSETID);

    auto guest_file = open_inode(inode, static_cast<int>(flags));

    // Clear file capabilities when truncating (O_TRUNC on open)
    if (flags & O_TRUNC)
        clear_file_capabilities(guest_file.fd(), false);

    Handle h = allocate_handle();

    auto hd = std::make_shared<HandleData>();
    hd->inode = inode;
    auto vf =
        std::make_shared<HandleData::ValidFile>(std::move(guest_file));
    hd->file_or_error = std::move(vf);
    insert_handle(h, hd);

    return {h, open_flags_for_cache_policy()};
}

ssize_t PassthroughFs::read(const Context& /*ctx*/, Inode inode,
                            Handle handle, ZeroCopyWriter& w, uint32_t size,
                            uint64_t offset,
                            std::optional<uint64_t> /*lock_owner*/,
                            uint32_t /*flags*/) {
    auto hd = find_handle(handle, inode);
    auto& vf =
        *std::get<std::shared_ptr<HandleData::ValidFile>>(hd->file_or_error);

    std::shared_lock lock(vf.mutex);
    return w.read_from_file_at(vf.file.fd(), size,
                               static_cast<off_t>(offset));
}

ssize_t PassthroughFs::write(const Context& /*ctx*/, Inode inode,
                             Handle handle, ZeroCopyReader& r, uint32_t size,
                             uint64_t offset,
                             std::optional<uint64_t> /*lock_owner*/,
                             bool delayed_write, bool kill_priv,
                             uint32_t /*flags*/) {
    auto hd = find_handle(handle, inode);
    auto& vf =
        *std::get<std::shared_ptr<HandleData::ValidFile>>(hd->file_or_error);

    std::shared_lock lock(vf.mutex);
    int fd = vf.file.fd();

    // Drop FSETID capability if killpriv_v2 and kill_priv
    std::optional<ScopedCaps> caps_guard;
    if (killpriv_v2_.load(std::memory_order_relaxed) && kill_priv)
        caps_guard.emplace(CAP_FSETID);

    // Clear file capabilities on write
    clear_file_capabilities(fd, false);

    // For non-delayed writes that need append semantics, use RWF_APPEND
    std::optional<int> write_flags;
    if (!delayed_write) {
        // Check if the file was opened with O_APPEND originally
        int fl = ::fcntl(fd, F_GETFL);
        if (fl >= 0 && (fl & O_APPEND))
            write_flags = oslib::RWF_APPEND_FLAG;
    }

    return r.write_to_file_at(fd, size, static_cast<off_t>(offset),
                              write_flags);
}

void PassthroughFs::flush(const Context& /*ctx*/, Inode inode, Handle handle,
                          uint64_t /*lock_owner*/) {
    auto hd = find_handle(handle, inode);
    int fd = hd->get_file_fd();

    // Emulate flush by dup + close to propagate errors
    int dup_fd = ::dup(fd);
    if (dup_fd < 0)
        throw_errno("dup for flush");
    if (::close(dup_fd) != 0)
        throw_errno("close dup for flush");
}

void PassthroughFs::fsync(const Context& /*ctx*/, Inode inode, bool datasync,
                          Handle handle) {
    auto hd = find_handle(handle, inode);
    int fd = hd->get_file_fd();

    int ret = datasync ? ::fdatasync(fd) : ::fsync(fd);
    if (ret != 0)
        throw_errno("fsync");
}

void PassthroughFs::release(const Context& /*ctx*/, Inode /*inode*/,
                            uint32_t /*flags*/, Handle handle,
                            bool /*flush*/, bool /*flock_release*/,
                            std::optional<uint64_t> /*lock_owner*/) {
    remove_handle(handle);
}

void PassthroughFs::fallocate(const Context& /*ctx*/, Inode inode,
                              Handle handle, uint32_t mode, uint64_t offset,
                              uint64_t length) {
    auto hd = find_handle(handle, inode);
    int fd = hd->get_file_fd();

    if (::fallocate64(fd, static_cast<int>(mode),
                      static_cast<off64_t>(offset),
                      static_cast<off64_t>(length)) != 0)
        throw_errno("fallocate");
}

// ===========================================================================
// Directories
// ===========================================================================

std::pair<std::optional<Handle>, uint32_t>
PassthroughFs::opendir(const Context& /*ctx*/, Inode inode,
                       uint32_t /*flags*/) {
    auto guest_file = open_inode(inode, O_RDONLY | O_DIRECTORY);

    Handle h = allocate_handle();
    auto hd = std::make_shared<HandleData>();
    hd->inode = inode;
    auto vf =
        std::make_shared<HandleData::ValidFile>(std::move(guest_file));
    hd->file_or_error = std::move(vf);
    insert_handle(h, hd);

    return {h, open_flags_for_dir_cache_policy()};
}

namespace {

// DirectoryIterator backed by ReadDir
class ReadDirIterator : public DirectoryIterator {
public:
    ReadDirIterator(int fd, uint64_t offset)
        : fd_(fd), offset_(offset), need_seek_(offset != 0) {}

    ~ReadDirIterator() override {
        if (fd_ >= 0) ::close(fd_);
    }

    bool next(DirEntry& entry) override {
        for (;;) {
            if (current_pos_ >= bytes_read_) {
                // Need to read more entries
                if (need_seek_) {
                    ::lseek(fd_, static_cast<off_t>(offset_), SEEK_SET);
                    need_seek_ = false;
                }

                long nread = ::syscall(SYS_getdents64, fd_, buf_,
                                       sizeof(buf_));
                if (nread < 0)
                    throw_errno("getdents64");
                if (nread == 0)
                    return false; // end of directory

                bytes_read_ = static_cast<size_t>(nread);
                current_pos_ = 0;
            }

            auto* d =
                reinterpret_cast<const LinuxDirent64*>(buf_ + current_pos_);
            current_pos_ += d->d_reclen;

            entry.ino = d->d_ino;
            entry.offset = d->d_off;
            entry.type = d->d_type;
            entry.name = std::string_view(d->d_name());

            return true;
        }
    }

private:
    int fd_;
    uint64_t offset_;
    bool need_seek_;
    uint8_t buf_[32768];
    size_t bytes_read_ = 0;
    size_t current_pos_ = 0;
};

} // anonymous namespace

std::unique_ptr<DirectoryIterator>
PassthroughFs::readdir(const Context& /*ctx*/, Inode inode, Handle handle,
                       uint32_t /*size*/, uint64_t offset) {
    auto hd = find_handle(handle, inode);
    int fd = hd->get_file_fd();

    // dup so the iterator can seek independently
    int dup_fd = ::dup(fd);
    if (dup_fd < 0)
        throw_errno("dup for readdir");

    return std::make_unique<ReadDirIterator>(dup_fd, offset);
}

std::unique_ptr<DirectoryIterator>
PassthroughFs::readdirplus(const Context& /*ctx*/, Inode inode, Handle handle,
                           uint32_t size, uint64_t offset) {
    // readdirplus uses the same iteration; the server layer does the
    // extra lookup per entry to fill in the Entry structs.
    auto hd = find_handle(handle, inode);
    int fd = hd->get_file_fd();

    int dup_fd = ::dup(fd);
    if (dup_fd < 0)
        throw_errno("dup for readdirplus");

    return std::make_unique<ReadDirIterator>(dup_fd, offset);
}

void PassthroughFs::releasedir(const Context& /*ctx*/, Inode /*inode*/,
                               uint32_t /*flags*/, Handle handle) {
    remove_handle(handle);
}

void PassthroughFs::fsyncdir(const Context& /*ctx*/, Inode inode,
                             bool datasync, Handle handle) {
    auto hd = find_handle(handle, inode);
    int fd = hd->get_file_fd();

    int ret = datasync ? ::fdatasync(fd) : ::fsync(fd);
    if (ret != 0)
        throw_errno("fsyncdir");
}

// ===========================================================================
// Extended Attributes
// ===========================================================================

// Block system.posix_acl_* xattrs when POSIX ACL is disabled.
// Returns true if the xattr should be blocked (caller should throw ENOTSUP).
static bool block_xattr(const char* name, bool posix_acl_enabled) {
    if (posix_acl_enabled)
        return false;
    return (std::strcmp(name, "system.posix_acl_access") == 0 ||
            std::strcmp(name, "system.posix_acl_default") == 0);
}

void PassthroughFs::setxattr(const Context& /*ctx*/, Inode inode,
                             const char* name, const uint8_t* value,
                             size_t size, uint32_t flags,
                             uint32_t extra_flags) {
    if (!cfg_.xattr)
        throw_error(ENOSYS, "xattr disabled");

    if (block_xattr(name, posix_acl_.load(std::memory_order_relaxed)))
        throw_error(ENOTSUP, "posix_acl xattr blocked");

    auto idata = inodes_.get(inode);
    if (!idata)
        throw_error(ENOENT, "inode not found");

    // Map guest xattr name → host xattr name
    std::string mapped_name;
    if (!xattr_map_.empty()) {
        auto [rule, mname] = xattr_map_.map_client_xattr(name);
        if (rule == XattrMap::AppliedRule::Deny)
            throw_error(EPERM, "xattr denied by map");
        if (rule == XattrMap::AppliedRule::Unsupported)
            throw_error(ENOTSUP, "xattr unsupported by map");
        mapped_name = std::move(mname);
    } else {
        mapped_name = name;
    }

    // Kill S_ISGID if requested via SETXATTR_ACL_KILL_SGID
    if (extra_flags & fuse::SETXATTR_ACL_KILL_SGID) {
        clear_sgid(idata->get_fd(), true);
    }

    if (is_safe_inode(idata->mode)) {
        // Open a real fd for fsetxattr
        int fd = open_inode_raw(*idata, O_RDONLY | O_CLOEXEC);
        int ret = ::fsetxattr(fd, mapped_name.c_str(), value, size,
                              static_cast<int>(flags));
        int e = errno;
        ::close(fd);
        if (ret != 0)
            throw_error(e, "fsetxattr");
    } else {
        // For symlinks etc., use /proc/self/fd path
        std::string fd_path = proc_fd_abs_path(idata->get_fd());
        if (::setxattr(fd_path.c_str(), mapped_name.c_str(), value, size,
                       static_cast<int>(flags)) != 0)
            throw_errno("setxattr via proc");
    }
}

GetxattrReply PassthroughFs::getxattr(const Context& /*ctx*/, Inode inode,
                                       const char* name, uint32_t size) {
    if (!cfg_.xattr)
        throw_error(ENOSYS, "xattr disabled");

    if (block_xattr(name, posix_acl_.load(std::memory_order_relaxed)))
        throw_error(ENOTSUP, "posix_acl xattr blocked");

    auto idata = inodes_.get(inode);
    if (!idata)
        throw_error(ENOENT, "inode not found");

    // Map xattr name
    std::string mapped_name;
    if (!xattr_map_.empty()) {
        auto [rule, mname] = xattr_map_.map_client_xattr(name);
        if (rule == XattrMap::AppliedRule::Deny)
            throw_error(ENODATA, "xattr denied by map");
        if (rule == XattrMap::AppliedRule::Unsupported)
            throw_error(ENOTSUP, "xattr unsupported by map");
        mapped_name = std::move(mname);
    } else {
        mapped_name = name;
    }

    if (size == 0) {
        // Size query
        ssize_t len;
        if (is_safe_inode(idata->mode)) {
            int fd = open_inode_raw(*idata, O_RDONLY | O_CLOEXEC);
            len = ::fgetxattr(fd, mapped_name.c_str(), nullptr, 0);
            int e = errno;
            ::close(fd);
            if (len < 0)
                throw_error(e, "fgetxattr size");
        } else {
            std::string fd_path = proc_fd_abs_path(idata->get_fd());
            len = ::getxattr(fd_path.c_str(), mapped_name.c_str(), nullptr, 0);
            if (len < 0)
                throw_errno("getxattr size via proc");
        }
        return GetxattrReply{GetxattrReply::Count, {}, static_cast<uint32_t>(len)};
    }

    // Value retrieval
    std::vector<uint8_t> buf(size);
    ssize_t len;
    if (is_safe_inode(idata->mode)) {
        int fd = open_inode_raw(*idata, O_RDONLY | O_CLOEXEC);
        len = ::fgetxattr(fd, mapped_name.c_str(), buf.data(), buf.size());
        int e = errno;
        ::close(fd);
        if (len < 0)
            throw_error(e, "fgetxattr");
    } else {
        std::string fd_path = proc_fd_abs_path(idata->get_fd());
        len = ::getxattr(fd_path.c_str(), mapped_name.c_str(), buf.data(),
                         buf.size());
        if (len < 0)
            throw_errno("getxattr via proc");
    }

    buf.resize(static_cast<size_t>(len));
    return GetxattrReply{GetxattrReply::Value, std::move(buf), 0};
}

ListxattrReply PassthroughFs::listxattr(const Context& /*ctx*/, Inode inode,
                                         uint32_t size) {
    if (!cfg_.xattr)
        throw_error(ENOSYS, "xattr disabled");

    auto idata = inodes_.get(inode);
    if (!idata)
        throw_error(ENOENT, "inode not found");

    if (size == 0) {
        // Size query
        ssize_t len;
        if (is_safe_inode(idata->mode)) {
            int fd = open_inode_raw(*idata, O_RDONLY | O_CLOEXEC);
            len = ::flistxattr(fd, nullptr, 0);
            int e = errno;
            ::close(fd);
            if (len < 0)
                throw_error(e, "flistxattr size");
        } else {
            std::string fd_path = proc_fd_abs_path(idata->get_fd());
            len = ::llistxattr(fd_path.c_str(), nullptr, 0);
            if (len < 0)
                throw_errno("llistxattr size via proc");
        }
        return ListxattrReply{ListxattrReply::Count, {},
                              static_cast<uint32_t>(len)};
    }

    // List retrieval
    std::vector<uint8_t> buf(size);
    ssize_t len;
    if (is_safe_inode(idata->mode)) {
        int fd = open_inode_raw(*idata, O_RDONLY | O_CLOEXEC);
        len = ::flistxattr(fd, reinterpret_cast<char*>(buf.data()),
                           buf.size());
        int e = errno;
        ::close(fd);
        if (len < 0)
            throw_error(e, "flistxattr");
    } else {
        std::string fd_path = proc_fd_abs_path(idata->get_fd());
        len = ::llistxattr(fd_path.c_str(),
                           reinterpret_cast<char*>(buf.data()), buf.size());
        if (len < 0)
            throw_errno("llistxattr via proc");
    }
    buf.resize(static_cast<size_t>(len));

    // Map host xattr names back to guest names
    if (!xattr_map_.empty()) {
        buf = xattr_map_.map_server_xattrlist(buf);
    }

    // Filter out posix_acl xattrs when ACL is disabled
    if (!posix_acl_.load(std::memory_order_relaxed)) {
        std::vector<uint8_t> filtered;
        const char* p = reinterpret_cast<const char*>(buf.data());
        const char* end = p + buf.size();
        while (p < end) {
            size_t entry_len = std::strlen(p) + 1;
            if (!block_xattr(p, false)) {
                filtered.insert(filtered.end(), p, p + entry_len);
            }
            p += entry_len;
        }
        buf = std::move(filtered);
    }

    return ListxattrReply{ListxattrReply::Names, std::move(buf), 0};
}

void PassthroughFs::removexattr(const Context& /*ctx*/, Inode inode,
                                const char* name) {
    if (!cfg_.xattr)
        throw_error(ENOSYS, "xattr disabled");

    if (block_xattr(name, posix_acl_.load(std::memory_order_relaxed)))
        throw_error(ENOTSUP, "posix_acl xattr blocked");

    auto idata = inodes_.get(inode);
    if (!idata)
        throw_error(ENOENT, "inode not found");

    // Map xattr name
    std::string mapped_name;
    if (!xattr_map_.empty()) {
        auto [rule, mname] = xattr_map_.map_client_xattr(name);
        if (rule == XattrMap::AppliedRule::Deny)
            throw_error(EPERM, "xattr denied by map");
        if (rule == XattrMap::AppliedRule::Unsupported)
            throw_error(ENOTSUP, "xattr unsupported by map");
        mapped_name = std::move(mname);
    } else {
        mapped_name = name;
    }

    if (is_safe_inode(idata->mode)) {
        int fd = open_inode_raw(*idata, O_RDONLY | O_CLOEXEC);
        int ret = ::fremovexattr(fd, mapped_name.c_str());
        int e = errno;
        ::close(fd);
        if (ret != 0)
            throw_error(e, "fremovexattr");
    } else {
        std::string fd_path = proc_fd_abs_path(idata->get_fd());
        if (::lremovexattr(fd_path.c_str(), mapped_name.c_str()) != 0)
            throw_errno("lremovexattr via proc");
    }
}

// ===========================================================================
// Access
// ===========================================================================

void PassthroughFs::access(const Context& ctx, Inode inode, uint32_t mask) {
    auto idata = inodes_.get(inode);
    if (!idata)
        throw_error(ENOENT, "inode not found");

    // Perform an access check using faccessat through /proc/self/fd
    // We need to stat and do manual permission checking since faccessat
    // doesn't work with O_PATH fds.

    struct stat st {};
    fstat_fd(idata->get_fd(), st);

    // For F_OK (existence), we're done if fstat succeeded
    if (mask == F_OK)
        return;

    // Map the caller's guest uid/gid to host
    auto host_uid = map_guest_uid(ctx.uid);
    auto host_gid = map_guest_gid(ctx.gid);

    // Root can access anything
    if (host_uid.value == 0)
        return;

    uint32_t granted = 0;

    if (st.st_uid == host_uid.value) {
        // Owner bits
        if (st.st_mode & S_IRUSR) granted |= R_OK;
        if (st.st_mode & S_IWUSR) granted |= W_OK;
        if (st.st_mode & S_IXUSR) granted |= X_OK;
    } else if (st.st_gid == host_gid.value) {
        // Group bits
        if (st.st_mode & S_IRGRP) granted |= R_OK;
        if (st.st_mode & S_IWGRP) granted |= W_OK;
        if (st.st_mode & S_IXGRP) granted |= X_OK;
    } else {
        // Other bits
        if (st.st_mode & S_IROTH) granted |= R_OK;
        if (st.st_mode & S_IWOTH) granted |= W_OK;
        if (st.st_mode & S_IXOTH) granted |= X_OK;
    }

    if ((mask & granted) != mask)
        throw_error(EACCES, "access denied");
}

// ===========================================================================
// Misc
// ===========================================================================

struct statvfs PassthroughFs::statfs(const Context& /*ctx*/, Inode inode) {
    auto idata = inodes_.get(inode);
    if (!idata)
        throw_error(ENOENT, "inode not found");

    std::string fd_path = proc_fd_abs_path(idata->get_fd());
    struct statvfs st {};
    if (::statvfs(fd_path.c_str(), &st) != 0)
        throw_errno("statvfs");

    return st;
}

uint64_t PassthroughFs::lseek(const Context& /*ctx*/, Inode inode,
                              Handle handle, uint64_t offset,
                              uint32_t whence) {
    auto hd = find_handle(handle, inode);
    int fd = hd->get_file_fd();

    off_t result = ::lseek(fd, static_cast<off_t>(offset),
                           static_cast<int>(whence));
    if (result == static_cast<off_t>(-1))
        throw_errno("lseek");

    return static_cast<uint64_t>(result);
}

ssize_t PassthroughFs::copy_file_range(const Context& /*ctx*/,
                                       Inode inode_in, Handle handle_in,
                                       uint64_t off_in, Inode inode_out,
                                       Handle handle_out, uint64_t off_out,
                                       uint64_t len, uint64_t flags) {
    auto hd_in = find_handle(handle_in, inode_in);
    auto hd_out = find_handle(handle_out, inode_out);

    int fd_in = hd_in->get_file_fd();
    int fd_out = hd_out->get_file_fd();

    loff_t off_in_val = static_cast<loff_t>(off_in);
    loff_t off_out_val = static_cast<loff_t>(off_out);

    ssize_t result = static_cast<ssize_t>(::syscall(
        SYS_copy_file_range, fd_in, &off_in_val, fd_out, &off_out_val,
        static_cast<size_t>(len), static_cast<unsigned int>(flags)));
    if (result < 0)
        throw_errno("copy_file_range");

    return result;
}

void PassthroughFs::syncfs(const Context& /*ctx*/, Inode inode) {
    auto idata = inodes_.get(inode);
    if (!idata)
        throw_error(ENOENT, "inode not found");

    // syncfs needs a real fd, not O_PATH
    int fd = open_inode_raw(*idata, O_RDONLY | O_CLOEXEC);
    int ret = ::syncfs(fd);
    int e = errno;
    ::close(fd);
    if (ret != 0)
        throw_error(e, "syncfs");
}

// ===========================================================================
// Internal helpers
// ===========================================================================

Handle PassthroughFs::allocate_handle() {
    return next_handle_.fetch_add(1, std::memory_order_relaxed);
}

std::shared_ptr<HandleData> PassthroughFs::find_handle(Handle handle,
                                                        Inode inode) {
    std::shared_lock lock(handles_mutex_);
    auto it = handles_.find(handle);
    if (it == handles_.end())
        throw_error(EBADF, "invalid handle");
    if (it->second->inode != inode)
        throw_error(EBADF, "handle/inode mismatch");
    return it->second;
}

void PassthroughFs::insert_handle(Handle handle,
                                   std::shared_ptr<HandleData> data) {
    std::unique_lock lock(handles_mutex_);
    handles_[handle] = std::move(data);
}

void PassthroughFs::remove_handle(Handle handle) {
    std::unique_lock lock(handles_mutex_);
    handles_.erase(handle);
}

uint32_t PassthroughFs::open_flags_for_cache_policy() const {
    switch (cfg_.cache_policy) {
    case CachePolicy::Never:    return fuse::FOPEN_DIRECT_IO;
    case CachePolicy::Metadata: return fuse::FOPEN_DIRECT_IO;
    case CachePolicy::Auto:     return 0;
    case CachePolicy::Always:   return fuse::FOPEN_KEEP_CACHE;
    }
    return 0;
}

uint32_t PassthroughFs::open_flags_for_dir_cache_policy() const {
    switch (cfg_.cache_policy) {
    case CachePolicy::Never:    return fuse::FOPEN_DIRECT_IO;
    case CachePolicy::Metadata: return fuse::FOPEN_KEEP_CACHE;
    case CachePolicy::Auto:     return 0;
    case CachePolicy::Always:   return fuse::FOPEN_KEEP_CACHE | fuse::FOPEN_CACHE_DIR;
    }
    return 0;
}

oslib::HostUid PassthroughFs::map_guest_uid(uint32_t guest_uid) const {
    return uid_map_.map_guest(oslib::GuestUid(guest_uid));
}

oslib::HostGid PassthroughFs::map_guest_gid(uint32_t guest_gid) const {
    return gid_map_.map_guest(oslib::GuestGid(guest_gid));
}

uint32_t PassthroughFs::map_host_uid(uint32_t host_uid) const {
    return uid_map_.map_host(oslib::HostUid(host_uid)).value;
}

uint32_t PassthroughFs::map_host_gid(uint32_t host_gid) const {
    return gid_map_.map_host(oslib::HostGid(host_gid)).value;
}

void PassthroughFs::map_stat_ids(struct stat& st) const {
    st.st_uid = map_host_uid(st.st_uid);
    st.st_gid = map_host_gid(st.st_gid);
}

UnixCredentialsGuard PassthroughFs::unix_credentials_guard(
    const Context& ctx, const Extensions& ext) {
    auto host_uid = map_guest_uid(ctx.uid);
    auto host_gid = map_guest_gid(ctx.gid);

    UnixCredentials creds(host_uid, host_gid);

    // Map supplementary groups if provided
    if (!ext.sup_gids.empty()) {
        std::vector<oslib::HostGid> host_gids;
        host_gids.reserve(ext.sup_gids.size());
        for (auto gid : ext.sup_gids)
            host_gids.push_back(map_guest_gid(gid));
        creds.add_supplementary_groups(true, host_gids);
    }

    return creds.set();
}

int PassthroughFs::get_inode_fd(Inode inode) {
    auto idata = inodes_.get(inode);
    if (!idata)
        throw_error(ENOENT, "inode not found");
    return idata->get_fd();
}

void PassthroughFs::clear_file_capabilities(int fd, bool is_opath) {
    // If xattr mapping doesn't allow security.capability, nothing to do
    if (!cfg_.xattr)
        return;

    std::string cap_name = "security.capability";
    if (!xattr_map_.empty()) {
        auto [rule, mapped] = xattr_map_.map_client_xattr(cap_name);
        if (rule != XattrMap::AppliedRule::Pass)
            return;
        cap_name = mapped;
    }

    if (is_opath) {
        // Use /proc/self/fd path for O_PATH fds
        std::string fd_path = proc_fd_abs_path(fd);
        // Best-effort removal — ignore ENODATA (attr not set)
        ::removexattr(fd_path.c_str(), cap_name.c_str());
    } else {
        ::fremovexattr(fd, cap_name.c_str());
    }
}

void PassthroughFs::clear_sgid(int fd, bool is_opath) {
    struct stat st {};
    fstat_fd(fd, st);

    if (!(st.st_mode & S_ISGID))
        return;

    mode_t new_mode = st.st_mode & ~static_cast<mode_t>(S_ISGID);

    if (is_opath) {
        std::string fd_path = proc_fd_path(proc_self_fd_, fd);
        if (::fchmodat(proc_self_fd_, fd_path.c_str(), new_mode, 0) != 0)
            throw_errno("fchmodat clear sgid");
    } else {
        if (::fchmod(fd, new_mode) != 0)
            throw_errno("fchmod clear sgid");
    }
}

void PassthroughFs::do_mknod_mkdir_symlink_secctx(int parent_fd,
                                                    const char* name,
                                                    const Extensions& ext) {
    if (!ext.secctx || ext.secctx->name.empty())
        return;

    // Open the newly created child with O_PATH | O_NOFOLLOW
    int child_fd = ::openat(parent_fd, name, O_PATH | O_NOFOLLOW | O_CLOEXEC);
    if (child_fd < 0) {
        // Best-effort — if we can't open, skip secctx
        return;
    }

    // Determine if safe for fsetxattr
    struct stat st {};
    if (::fstatat(child_fd, "", &st, AT_EMPTY_PATH) == 0 &&
        is_safe_inode(st.st_mode)) {
        // Open a real fd for fsetxattr
        std::string fd_path = proc_fd_abs_path(child_fd);
        int real_fd = ::open(fd_path.c_str(), O_RDONLY | O_CLOEXEC);
        if (real_fd >= 0) {
            ::fsetxattr(real_fd, ext.secctx->name.c_str(),
                        ext.secctx->secctx.data(), ext.secctx->secctx.size(),
                        0);
            ::close(real_fd);
        }
    } else {
        // Symlinks etc. — use path-based setxattr
        std::string fd_path = proc_fd_abs_path(child_fd);
        ::setxattr(fd_path.c_str(), ext.secctx->name.c_str(),
                   ext.secctx->secctx.data(), ext.secctx->secctx.size(), 0);
    }

    ::close(child_fd);
}

// ===========================================================================
// Migration (SerializableFileSystem)
// ===========================================================================

void PassthroughFs::prepare_serialization(std::atomic<bool>& cancel) {
    if (!migration_) {
        migration_ = std::make_unique<DeviceStateMigration>(*this);
    }
    migration_->prepare(cancel);
}

void PassthroughFs::serialize(int state_pipe_fd) {
    if (!migration_) {
        throw std::runtime_error("prepare_serialization not called");
    }
    auto data = migration_->serialize();
    // Write to pipe fd
    const uint8_t* ptr = data.data();
    size_t remaining = data.size();
    while (remaining > 0) {
        ssize_t written = ::write(state_pipe_fd, ptr, remaining);
        if (written < 0) {
            if (errno == EINTR) continue;
            throw_errno("migration: write");
        }
        ptr += written;
        remaining -= static_cast<size_t>(written);
    }
}

void PassthroughFs::deserialize_and_apply(int state_pipe_fd) {
    if (!migration_) {
        migration_ = std::make_unique<DeviceStateMigration>(*this);
    }
    // Read all data from pipe fd
    std::vector<uint8_t> data;
    uint8_t buf[4096];
    for (;;) {
        ssize_t n = ::read(state_pipe_fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            throw_errno("migration: read");
        }
        if (n == 0) break;
        data.insert(data.end(), buf, buf + n);
    }
    migration_->deserialize_and_apply(data);
}

} // namespace virtiofsd
