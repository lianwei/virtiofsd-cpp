#pragma once

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <fcntl.h>
#include <optional>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <unistd.h>

namespace virtiofsd::oslib {

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

constexpr int VIRTIOFSD_MAX_HANDLE_SZ = 128;
constexpr unsigned int OPEN_TREE_CLONE = 1;
constexpr unsigned int OPEN_TREE_CLOEXEC = O_CLOEXEC;
constexpr unsigned int VIRTIOFSD_AT_RECURSIVE = 0x8000;
constexpr unsigned int MOVE_MOUNT_F_EMPTY_PATH = 0x00000004;

// ---------------------------------------------------------------------------
// Structs & Types
// ---------------------------------------------------------------------------

struct OsFacts {
    bool has_openat2;  // true if kernel >= 5.6
};

/// RAII umask guard – restores previous umask on destruction.
class ScopedUmask {
public:
    explicit ScopedUmask(mode_t mask);
    ~ScopedUmask();
    ScopedUmask(const ScopedUmask&) = delete;
    ScopedUmask& operator=(const ScopedUmask&) = delete;

private:
    mode_t old_mask_;
};

// Strongly-typed UID/GID wrappers

struct HostUid {
    uint32_t value;
    explicit HostUid(uint32_t v = 0) : value(v) {}
    bool operator==(const HostUid& o) const { return value == o.value; }
};

struct HostGid {
    uint32_t value;
    explicit HostGid(uint32_t v = 0) : value(v) {}
    bool operator==(const HostGid& o) const { return value == o.value; }
};

struct GuestUid {
    uint32_t value;
    explicit GuestUid(uint32_t v = 0) : value(v) {}
    bool operator==(const GuestUid& o) const { return value == o.value; }
};

struct GuestGid {
    uint32_t value;
    explicit GuestGid(uint32_t v = 0) : value(v) {}
    bool operator==(const GuestGid& o) const { return value == o.value; }
};

/// File handle structure for name_to_handle_at / open_by_handle_at.
struct CFileHandle {
    unsigned int handle_bytes;
    int handle_type;
    uint8_t f_handle[VIRTIOFSD_MAX_HANDLE_SZ];
};

/// I/O flags for preadv2.
enum ReadvFlags : int {
    RWF_HIPRI_FLAG  = 0x00000001,
    RWF_NOWAIT_FLAG = 0x00000008,
};

/// I/O flags for pwritev2.
enum WritevFlags : int {
    RWF_HIPRI_FLAG_W  = 0x00000001,
    RWF_DSYNC_FLAG    = 0x00000002,
    RWF_SYNC_FLAG     = 0x00000004,
    RWF_APPEND_FLAG   = 0x00000010,
    RWF_NOAPPEND_FLAG = 0x00000020,
};

/// A pair of pipe file descriptors.
struct PipePair {
    int read_fd;
    int write_fd;
};

// ---------------------------------------------------------------------------
// Functions
// ---------------------------------------------------------------------------

/// Probe the running kernel for available features.
OsFacts detect_os_facts();

// -- File operations --------------------------------------------------------

int openat_cloexec(int dirfd, const char* path, int flags, mode_t mode = 0);

/// Open relative to a directory, using openat2(RESOLVE_IN_ROOT |
/// RESOLVE_NO_MAGICLINKS) when available, falling back to plain openat.
int do_open_relative_to(int dirfd, const char* path, int flags,
                        const OsFacts& facts,
                        std::optional<mode_t> mode = std::nullopt);

// -- Mount operations -------------------------------------------------------

void do_mount(const char* source, const char* target, const char* fstype,
              unsigned long flags, const void* data = nullptr);
void do_umount2(const char* target, int flags);
int do_open_tree(int dirfd, const char* path, unsigned int flags);
void do_move_mount(int from_dirfd, const char* from_path, int to_dirfd,
                   const char* to_path, unsigned int flags);

// -- File handle operations -------------------------------------------------

int name_to_handle_at(int dirfd, const char* name, CFileHandle& handle,
                      int& mount_id, int flags);
int open_by_handle_at(int mount_fd, const CFileHandle& handle, int flags);

// -- Per-thread credential changes (raw syscalls, NOT libc wrappers!) -------

void seteffuid(HostUid uid);
void seteffgid(HostGid gid);
void setsupgroups(const HostGid* gids, size_t count);
void dropsupgroups();

// -- Vectored I/O -----------------------------------------------------------

ssize_t preadv_at(int fd, const struct iovec* iov, int iovcnt, off64_t offset,
                  std::optional<int> flags = std::nullopt);
ssize_t pwritev_at(int fd, const struct iovec* iov, int iovcnt,
                   off64_t offset,
                   std::optional<int> flags = std::nullopt);

// -- Pipe creation ----------------------------------------------------------

PipePair pipe_cloexec();

// -- Misc -------------------------------------------------------------------

void do_fchdir(int fd);
void do_fchmod(int fd, mode_t mode);
void do_fchmodat(int dirfd, const char* path, mode_t mode, int flags);
mode_t do_umask(mode_t mask);

// -- Namespace / chroot -----------------------------------------------------

void do_pivot_root(const char* new_root, const char* put_old);
void do_unshare(int flags);
void do_chroot(const char* path);

}  // namespace virtiofsd::oslib
