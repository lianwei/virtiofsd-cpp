#include "virtiofsd/oslib.h"

#include <cerrno>
#include <cstring>
#include <sched.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <system_error>
#include <unistd.h>

// openat2 support – the struct and syscall number may not be available in
// older toolchain headers, so we define them ourselves when necessary.
#ifndef SYS_openat2
#define SYS_openat2 __NR_openat2
#endif

#ifndef __NR_openat2
#if defined(__x86_64__)
#define __NR_openat2 437
#elif defined(__aarch64__)
#define __NR_openat2 437
#else
#define __NR_openat2 437
#endif
#endif

#ifndef __NR_open_tree
#define __NR_open_tree 428
#endif

#ifndef __NR_move_mount
#define __NR_move_mount 429
#endif

// Kernel struct for openat2 (may not be in headers).
struct kernel_open_how {
    uint64_t flags;
    uint64_t mode;
    uint64_t resolve;
};

#ifndef RESOLVE_IN_ROOT
#define RESOLVE_IN_ROOT 0x10
#endif
#ifndef RESOLVE_NO_MAGICLINKS
#define RESOLVE_NO_MAGICLINKS 0x02
#endif

namespace virtiofsd::oslib {

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

namespace {

[[noreturn]] void throw_errno(const char* what) {
    throw std::system_error(errno, std::system_category(), what);
}

}  // namespace

// ---------------------------------------------------------------------------
// OsFacts
// ---------------------------------------------------------------------------

OsFacts detect_os_facts() {
    OsFacts facts{};

    // Probe for openat2: call with obviously invalid args; if the syscall
    // number is recognised the kernel returns EFAULT (or similar), but if
    // it doesn't exist we get ENOSYS.
    long ret = syscall(__NR_openat2, -1, nullptr, nullptr,
                       static_cast<size_t>(0));
    facts.has_openat2 = !(ret == -1 && errno == ENOSYS);

    return facts;
}

// ---------------------------------------------------------------------------
// ScopedUmask
// ---------------------------------------------------------------------------

ScopedUmask::ScopedUmask(mode_t mask) : old_mask_(::umask(mask)) {}

ScopedUmask::~ScopedUmask() { ::umask(old_mask_); }

// ---------------------------------------------------------------------------
// File operations
// ---------------------------------------------------------------------------

int openat_cloexec(int dirfd, const char* path, int flags, mode_t mode) {
    int fd = ::openat(dirfd, path, flags | O_CLOEXEC, mode);
    if (fd < 0)
        throw_errno("openat_cloexec");
    return fd;
}

int do_open_relative_to(int dirfd, const char* path, int flags,
                        const OsFacts& facts, std::optional<mode_t> mode) {
    if (facts.has_openat2) {
        kernel_open_how how{};
        how.flags = static_cast<uint64_t>(flags | O_CLOEXEC);
        how.mode = mode.value_or(0);
        how.resolve = RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS;

        long fd = syscall(__NR_openat2, dirfd, path, &how, sizeof(how));
        if (fd < 0)
            throw_errno("openat2");
        return static_cast<int>(fd);
    }

    // Fallback to plain openat.
    return openat_cloexec(dirfd, path, flags, mode.value_or(0));
}

// ---------------------------------------------------------------------------
// Mount operations
// ---------------------------------------------------------------------------

void do_mount(const char* source, const char* target, const char* fstype,
              unsigned long flags, const void* data) {
    if (::mount(source, target, fstype, flags, data) != 0)
        throw_errno("mount");
}

void do_umount2(const char* target, int flags) {
    if (::umount2(target, flags) != 0)
        throw_errno("umount2");
}

int do_open_tree(int dirfd, const char* path, unsigned int flags) {
    long fd = syscall(__NR_open_tree, dirfd, path, flags);
    if (fd < 0)
        throw_errno("open_tree");
    return static_cast<int>(fd);
}

void do_move_mount(int from_dirfd, const char* from_path, int to_dirfd,
                   const char* to_path, unsigned int flags) {
    long ret = syscall(__NR_move_mount, from_dirfd, from_path, to_dirfd,
                       to_path, flags);
    if (ret < 0)
        throw_errno("move_mount");
}

// ---------------------------------------------------------------------------
// File handle operations
// ---------------------------------------------------------------------------

int name_to_handle_at(int dirfd, const char* name, CFileHandle& handle,
                      int& mount_id, int flags) {
    // The kernel's file_handle has: unsigned int handle_bytes, int handle_type,
    // unsigned char f_handle[]. Our CFileHandle is layout-compatible up to
    // MAX_HANDLE_SZ bytes of payload.
    struct file_handle* fh = reinterpret_cast<struct file_handle*>(&handle);
    fh->handle_bytes = VIRTIOFSD_MAX_HANDLE_SZ;

    int ret = ::name_to_handle_at(dirfd, name, fh, &mount_id, flags);
    if (ret < 0)
        throw_errno("name_to_handle_at");
    return ret;
}

int open_by_handle_at(int mount_fd, const CFileHandle& handle, int flags) {
    const struct file_handle* fh =
        reinterpret_cast<const struct file_handle*>(&handle);
    int fd = ::open_by_handle_at(mount_fd, const_cast<struct file_handle*>(fh),
                                 flags);
    if (fd < 0)
        throw_errno("open_by_handle_at");
    return fd;
}

// ---------------------------------------------------------------------------
// Per-thread credential changes  (raw syscalls – NOT libc wrappers!)
// ---------------------------------------------------------------------------

void seteffuid(HostUid uid) {
    // setresuid(-1, euid, -1): change only the effective UID.
    if (syscall(SYS_setresuid, static_cast<uid_t>(-1), uid.value,
                static_cast<uid_t>(-1)) != 0)
        throw_errno("setresuid (seteffuid)");
}

void seteffgid(HostGid gid) {
    if (syscall(SYS_setresgid, static_cast<gid_t>(-1), gid.value,
                static_cast<gid_t>(-1)) != 0)
        throw_errno("setresgid (seteffgid)");
}

void setsupgroups(const HostGid* gids, size_t count) {
    // Build a plain gid_t array for the kernel.
    // For typical use‐cases count is small; stack allocation is fine.
    constexpr size_t kStackLimit = 64;
    gid_t stack_buf[kStackLimit];
    gid_t* buf = (count <= kStackLimit) ? stack_buf : new gid_t[count];

    for (size_t i = 0; i < count; ++i)
        buf[i] = static_cast<gid_t>(gids[i].value);

    long ret = syscall(SYS_setgroups, count, buf);
    if (buf != stack_buf)
        delete[] buf;
    if (ret != 0)
        throw_errno("setgroups (setsupgroups)");
}

void dropsupgroups() {
    if (syscall(SYS_setgroups, 0, nullptr) != 0)
        throw_errno("setgroups (dropsupgroups)");
}

// ---------------------------------------------------------------------------
// Vectored I/O
// ---------------------------------------------------------------------------

ssize_t preadv_at(int fd, const struct iovec* iov, int iovcnt, off64_t offset,
                  std::optional<int> flags) {
    ssize_t ret;
    if (flags.has_value()) {
        ret = ::preadv2(fd, iov, iovcnt, offset, flags.value());
    } else {
        ret = ::preadv(fd, iov, iovcnt, offset);
    }
    if (ret < 0)
        throw_errno("preadv_at");
    return ret;
}

ssize_t pwritev_at(int fd, const struct iovec* iov, int iovcnt, off64_t offset,
                   std::optional<int> flags) {
    ssize_t ret;
    if (flags.has_value()) {
        ret = ::pwritev2(fd, iov, iovcnt, offset, flags.value());
    } else {
        ret = ::pwritev(fd, iov, iovcnt, offset);
    }
    if (ret < 0)
        throw_errno("pwritev_at");
    return ret;
}

// ---------------------------------------------------------------------------
// Pipe
// ---------------------------------------------------------------------------

PipePair pipe_cloexec() {
    int fds[2];
    if (::pipe2(fds, O_CLOEXEC) != 0)
        throw_errno("pipe2");
    return PipePair{fds[0], fds[1]};
}

// ---------------------------------------------------------------------------
// Misc
// ---------------------------------------------------------------------------

void do_fchdir(int fd) {
    if (::fchdir(fd) != 0)
        throw_errno("fchdir");
}

void do_fchmod(int fd, mode_t mode) {
    if (::fchmod(fd, mode) != 0)
        throw_errno("fchmod");
}

void do_fchmodat(int dirfd, const char* path, mode_t mode, int flags) {
    if (::fchmodat(dirfd, path, mode, flags) != 0)
        throw_errno("fchmodat");
}

mode_t do_umask(mode_t mask) { return ::umask(mask); }

// ---------------------------------------------------------------------------
// Namespace / chroot
// ---------------------------------------------------------------------------

void do_pivot_root(const char* new_root, const char* put_old) {
    if (syscall(SYS_pivot_root, new_root, put_old) != 0)
        throw_errno("pivot_root");
}

void do_unshare(int flags) {
    if (::unshare(flags) != 0)
        throw_errno("unshare");
}

void do_chroot(const char* path) {
    if (::chroot(path) != 0)
        throw_errno("chroot");
}

}  // namespace virtiofsd::oslib
