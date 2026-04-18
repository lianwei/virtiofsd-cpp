#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string>
#include <variant>
#include <vector>

#include "virtiofsd/credentials.h"
#include "virtiofsd/device_state.h"
#include "virtiofsd/file_handle.h"
#include "virtiofsd/filesystem.h"
#include "virtiofsd/fuse_protocol.h"
#include "virtiofsd/guest_fd_limit.h"
#include "virtiofsd/id_map.h"
#include "virtiofsd/inode_store.h"
#include "virtiofsd/mount_fd.h"
#include "virtiofsd/oslib.h"
#include "virtiofsd/read_dir.h"
#include "virtiofsd/xattr_map.h"

namespace virtiofsd {

// ---------------------------------------------------------------------------
// Cache policy determines how the FUSE kernel module caches file data
// ---------------------------------------------------------------------------
enum class CachePolicy {
    Never,     // FOPEN_DIRECT_IO on every open — no caching at all
    Metadata,  // Cache metadata/directories but not file content
    Auto,      // Default kernel caching (invalidation based on mtime/size)
    Always,    // FOPEN_KEEP_CACHE — never invalidate unless explicitly asked
};

// ---------------------------------------------------------------------------
// Configuration for PassthroughFs
// ---------------------------------------------------------------------------
struct PassthroughConfig {
    std::string source;               // Host directory to export
    std::string tag;                  // Virtio tag presented to the guest

    Duration entry_timeout{std::chrono::seconds(5)};
    Duration attr_timeout{std::chrono::seconds(5)};

    CachePolicy cache_policy = CachePolicy::Auto;
    bool writeback = false;
    bool xattr = false;
    InodeFileHandlesMode inode_file_handles = InodeFileHandlesMode::Never;
    bool readdirplus = true;
    bool killpriv_v2 = false;
    bool posix_acl = false;
    bool security_label = false;
    bool allow_direct_io = false;
    bool allow_mmap = false;
    bool clean_noatime = true;
    bool preserve_noatime = false;
    bool announce_submounts = false;
    bool migration = false;
    MigrationMode migration_mode = MigrationMode::FindPaths;
    MigrationOnError migration_on_error = MigrationOnError::Abort;
    bool migration_verify_handles = false;
    bool migration_confirm_paths = false;
    uint64_t guest_fd_limit = UINT64_MAX;
    std::string mountinfo_prefix;
    int proc_sfd_rawfd = -1;
    int proc_mountinfo_rawfd = -1;
    std::string xattr_security_capability = "security.capability";

    // ID mapping rules (guest ↔ host, namespace-level)
    std::vector<std::string> uid_map_rules;
    std::vector<std::string> gid_map_rules;
    std::string xattr_map_rules;

    // Soft ID translation rules (application-level)
    std::vector<std::string> translate_uid_rules;
    std::vector<std::string> translate_gid_rules;
};

// ---------------------------------------------------------------------------
// Per-open-file handle data
// ---------------------------------------------------------------------------
struct HandleData {
    Inode inode = 0;

    struct ValidFile {
        mutable std::shared_mutex mutex;
        GuestFile file;
        explicit ValidFile(GuestFile f) : file(std::move(f)) {}
    };

    // Either a valid file or an error from deserialization
    std::variant<std::shared_ptr<ValidFile>, std::error_code> file_or_error;

    // Obtain the raw fd (throws system_error if file_or_error holds an error)
    int get_file_fd() const;
};

// ---------------------------------------------------------------------------
// RAII helper — changes CWD to /proc/self/fd, restores on destruction
// ---------------------------------------------------------------------------
class ScopedWorkingDirectory {
public:
    explicit ScopedWorkingDirectory(int new_dir_fd);
    ~ScopedWorkingDirectory();

    ScopedWorkingDirectory(const ScopedWorkingDirectory&) = delete;
    ScopedWorkingDirectory& operator=(const ScopedWorkingDirectory&) = delete;

private:
    int saved_fd_ = -1; // O_PATH fd to the old CWD
};

// ---------------------------------------------------------------------------
// PassthroughFs — the main filesystem implementation
// ---------------------------------------------------------------------------
class PassthroughFs : public FileSystem, public SerializableFileSystem {
    friend class DeviceStateMigration;

public:
    explicit PassthroughFs(PassthroughConfig cfg);
    ~PassthroughFs() override;

    PassthroughFs(const PassthroughFs&) = delete;
    PassthroughFs& operator=(const PassthroughFs&) = delete;

    // ========= Lifecycle =====================================================
    uint64_t init(uint64_t capable) override;
    void destroy() override;

    // ========= Lookup & Forget ===============================================
    Entry lookup(const Context& ctx, Inode parent, const char* name) override;
    void forget(const Context& ctx, Inode inode, uint64_t count) override;
    void batch_forget(const Context& ctx,
                      const std::vector<std::pair<Inode, uint64_t>>& requests) override;

    // ========= Attributes ====================================================
    std::pair<struct stat, Duration> getattr(
        const Context& ctx, Inode inode,
        std::optional<Handle> handle) override;
    std::pair<struct stat, Duration> setattr(
        const Context& ctx, Inode inode, const struct stat& attr,
        std::optional<Handle> handle, uint32_t valid) override;

    // ========= Symlinks ======================================================
    std::vector<uint8_t> readlink(const Context& ctx, Inode inode) override;
    Entry symlink(const Context& ctx, const char* linkname,
                  Inode parent, const char* name,
                  const Extensions& ext) override;

    // ========= Node Creation =================================================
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

    // ========= Links & Renames ===============================================
    Entry link(const Context& ctx, Inode inode,
               Inode newparent, const char* newname) override;
    void rename(const Context& ctx, Inode olddir, const char* oldname,
                Inode newdir, const char* newname, uint32_t flags) override;

    // ========= File I/O ======================================================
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

    // ========= Directories ===================================================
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

    // ========= Extended Attributes ===========================================
    void setxattr(const Context& ctx, Inode inode, const char* name,
                  const uint8_t* value, size_t size,
                  uint32_t flags, uint32_t extra_flags) override;
    GetxattrReply getxattr(const Context& ctx, Inode inode,
                           const char* name, uint32_t size) override;
    ListxattrReply listxattr(const Context& ctx, Inode inode,
                             uint32_t size) override;
    void removexattr(const Context& ctx, Inode inode, const char* name) override;

    // ========= Misc ==========================================================
    void access(const Context& ctx, Inode inode, uint32_t mask) override;
    struct statvfs statfs(const Context& ctx, Inode inode) override;
    uint64_t lseek(const Context& ctx, Inode inode, Handle handle,
                   uint64_t offset, uint32_t whence) override;
    ssize_t copy_file_range(const Context& ctx,
        Inode inode_in, Handle handle_in, uint64_t off_in,
        Inode inode_out, Handle handle_out, uint64_t off_out,
        uint64_t len, uint64_t flags) override;
    void syncfs(const Context& ctx, Inode inode) override;

    // ========= Migration (SerializableFileSystem) ============================
    void prepare_serialization(std::atomic<bool>& cancel) override;
    void serialize(int state_pipe_fd) override;
    void deserialize_and_apply(int state_pipe_fd) override;

private:
    // ========= Internal helpers ===============================================

    // Core lookup — opens name relative to parent, creates/finds inode
    Entry do_lookup(Inode parent, const char* name);

    // Get (stat, attr_timeout) for an inode
    std::pair<struct stat, Duration> do_getattr(Inode inode);

    // Open inode with given flags, handling writeback quirks
    GuestFile open_inode(Inode inode, int flags);

    // Open inode via /proc/self/fd or open_by_handle_at
    int open_inode_raw(const InodeData& inode_data, int flags);

    // Allocate a new unique handle number
    Handle allocate_handle();

    // Lookup a handle and verify it belongs to the expected inode
    std::shared_ptr<HandleData> find_handle(Handle handle, Inode inode);

    // Store a handle
    void insert_handle(Handle handle, std::shared_ptr<HandleData> data);

    // Remove a handle
    void remove_handle(Handle handle);

    // Open flags for cache_policy (FOPEN_*)
    uint32_t open_flags_for_cache_policy() const;
    uint32_t open_flags_for_dir_cache_policy() const;

    // Map guest uid/gid → host uid/gid
    oslib::HostUid map_guest_uid(uint32_t guest_uid) const;
    oslib::HostGid map_guest_gid(uint32_t guest_gid) const;

    // Map host uid/gid → guest uid/gid
    uint32_t map_host_uid(uint32_t host_uid) const;
    uint32_t map_host_gid(uint32_t host_gid) const;

    // Map stat uid/gid from host → guest
    void map_stat_ids(struct stat& st) const;

    // Switch thread credentials to match the guest caller
    UnixCredentialsGuard unix_credentials_guard(
        const Context& ctx, const Extensions& ext);

    // Clear file capabilities xattr on write
    void clear_file_capabilities(int fd, bool is_opath);

    // Clear S_ISGID bit
    void clear_sgid(int fd, bool is_opath);

    // Apply security context to a newly created node
    void do_mknod_mkdir_symlink_secctx(
        int parent_fd, const char* name, const Extensions& ext);

    // Get the inode fd (O_PATH) for an inode
    int get_inode_fd(Inode inode);

    // ========= Data members ==================================================

    PassthroughConfig cfg_;

    InodeStore inodes_;

    std::atomic<uint64_t> next_handle_{0};
    mutable std::shared_mutex handles_mutex_;
    std::map<Handle, std::shared_ptr<HandleData>> handles_;

    int proc_self_fd_ = -1;           // fd to /proc/self/fd

    UidMap uid_map_;
    GidMap gid_map_;
    XattrMap xattr_map_;

    std::shared_ptr<GuestFdSemaphore> fd_semaphore_;
    std::shared_ptr<MountFds> mount_fds_;

    std::atomic<bool> posix_acl_{false};
    std::atomic<bool> writeback_{false};
    std::atomic<bool> killpriv_v2_{false};

    std::atomic<uint64_t> next_inode_{fuse::ROOT_ID + 1};

    oslib::OsFacts os_facts_;

    std::unique_ptr<DeviceStateMigration> migration_;
};

} // namespace virtiofsd
