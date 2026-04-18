#include "virtiofsd/seccomp.h"

#include <cerrno>
#include <system_error>

#include <seccomp.h>
#include <unistd.h>

namespace virtiofsd {

void enable_seccomp(bool allow_remote_logging) {
    // Default action: kill the process on any disallowed syscall
    scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_KILL_PROCESS);
    if (!ctx) {
        throw std::system_error(errno, std::system_category(),
                                "seccomp_init failed");
    }

    // RAII cleanup
    struct CtxGuard {
        scmp_filter_ctx c;
        ~CtxGuard() { seccomp_release(c); }
    } guard{ctx};

    auto allow = [&](int syscall_num) {
        int rc = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, syscall_num, 0);
        if (rc < 0) {
            throw std::system_error(-rc, std::system_category(),
                                    "seccomp_rule_add failed");
        }
    };

    // Allowed syscalls — comprehensive list matching Rust virtiofsd plus
    // C++ runtime requirements.
    allow(SCMP_SYS(accept4));
    allow(SCMP_SYS(brk));
    allow(SCMP_SYS(capget));
    allow(SCMP_SYS(capset));
    allow(SCMP_SYS(clock_gettime));
    allow(SCMP_SYS(clone));
    allow(SCMP_SYS(close));
    allow(SCMP_SYS(copy_file_range));
    allow(SCMP_SYS(dup));
    allow(SCMP_SYS(dup2));
    allow(SCMP_SYS(dup3));
    allow(SCMP_SYS(epoll_create));
    allow(SCMP_SYS(epoll_create1));
    allow(SCMP_SYS(epoll_ctl));
    allow(SCMP_SYS(epoll_pwait));
    allow(SCMP_SYS(epoll_wait));
    allow(SCMP_SYS(eventfd2));
    allow(SCMP_SYS(exit));
    allow(SCMP_SYS(exit_group));
    allow(SCMP_SYS(fallocate));
    allow(SCMP_SYS(fchdir));
    allow(SCMP_SYS(fchmod));
    allow(SCMP_SYS(fchmodat));
    allow(SCMP_SYS(fchownat));
    allow(SCMP_SYS(fcntl));
    allow(SCMP_SYS(fdatasync));
    allow(SCMP_SYS(fgetxattr));
    allow(SCMP_SYS(flistxattr));
    allow(SCMP_SYS(flock));
    allow(SCMP_SYS(fremovexattr));
    allow(SCMP_SYS(fsetxattr));
    allow(SCMP_SYS(fstat));
    allow(SCMP_SYS(fstatfs));
    allow(SCMP_SYS(fsync));
    allow(SCMP_SYS(ftruncate));
    allow(SCMP_SYS(futex));
    allow(SCMP_SYS(getdents));
    allow(SCMP_SYS(getdents64));
    allow(SCMP_SYS(getegid));
    allow(SCMP_SYS(geteuid));
    allow(SCMP_SYS(getpid));
    allow(SCMP_SYS(getrandom));
    allow(SCMP_SYS(gettid));
    allow(SCMP_SYS(gettimeofday));
    allow(SCMP_SYS(getxattr));
    allow(SCMP_SYS(ioctl));
    allow(SCMP_SYS(lgetxattr));
    allow(SCMP_SYS(linkat));
    allow(SCMP_SYS(listxattr));
    allow(SCMP_SYS(llistxattr));
    allow(SCMP_SYS(lremovexattr));
    allow(SCMP_SYS(lseek));
    allow(SCMP_SYS(lsetxattr));
    allow(SCMP_SYS(madvise));
    allow(SCMP_SYS(membarrier));
    allow(SCMP_SYS(mkdirat));
    allow(SCMP_SYS(mknodat));
    allow(SCMP_SYS(mmap));
    allow(SCMP_SYS(move_mount));
    allow(SCMP_SYS(mprotect));
    allow(SCMP_SYS(mremap));
    allow(SCMP_SYS(munmap));
    allow(SCMP_SYS(name_to_handle_at));
    allow(SCMP_SYS(newfstatat));
    allow(SCMP_SYS(open));
    allow(SCMP_SYS(open_by_handle_at));
    allow(SCMP_SYS(open_tree));
    allow(SCMP_SYS(openat));
    allow(SCMP_SYS(pidfd_open));
    allow(SCMP_SYS(pipe2));
    allow(SCMP_SYS(ppoll));
    allow(SCMP_SYS(prctl));
    allow(SCMP_SYS(pread64));
    allow(SCMP_SYS(preadv));
    allow(SCMP_SYS(preadv2));
    allow(SCMP_SYS(pwrite64));
    allow(SCMP_SYS(pwritev));
    allow(SCMP_SYS(pwritev2));
    allow(SCMP_SYS(read));
    allow(SCMP_SYS(readlink));
    allow(SCMP_SYS(readlinkat));
    allow(SCMP_SYS(readv));
    allow(SCMP_SYS(recvmsg));
    allow(SCMP_SYS(removexattr));
    allow(SCMP_SYS(renameat));
    allow(SCMP_SYS(renameat2));
    allow(SCMP_SYS(rseq));
    allow(SCMP_SYS(rt_sigaction));
    allow(SCMP_SYS(rt_sigprocmask));
    allow(SCMP_SYS(rt_sigreturn));
    allow(SCMP_SYS(sched_getaffinity));
    allow(SCMP_SYS(sched_yield));
    allow(SCMP_SYS(sendmsg));
    allow(SCMP_SYS(set_robust_list));
    allow(SCMP_SYS(set_tid_address));
    allow(SCMP_SYS(setgroups));
    allow(SCMP_SYS(setresgid));
    allow(SCMP_SYS(setresuid));
    allow(SCMP_SYS(setxattr));
    allow(SCMP_SYS(sigaltstack));
    allow(SCMP_SYS(statfs));
    allow(SCMP_SYS(statx));
    allow(SCMP_SYS(symlinkat));
    allow(SCMP_SYS(syncfs));
    allow(SCMP_SYS(tgkill));
    allow(SCMP_SYS(time));
    allow(SCMP_SYS(tkill));
    allow(SCMP_SYS(umask));
    allow(SCMP_SYS(unlink));
    allow(SCMP_SYS(unlinkat));
    allow(SCMP_SYS(unshare));
    allow(SCMP_SYS(utimensat));
    allow(SCMP_SYS(waitid));
    allow(SCMP_SYS(write));
    allow(SCMP_SYS(writev));

    // Newer syscalls — guard for older kernels/headers
#ifdef __NR_clone3
    allow(SCMP_SYS(clone3));
#endif
#ifdef __NR_close_range
    allow(SCMP_SYS(close_range));
#endif
#ifdef __NR_epoll_pwait2
    allow(SCMP_SYS(epoll_pwait2));
#endif
#ifdef __NR_futex_waitv
    allow(SCMP_SYS(futex_waitv));
#endif
#ifdef __NR_openat2
    allow(SCMP_SYS(openat2));
#endif

    // Conditionally allow sendto for syslog remote logging
    if (allow_remote_logging) {
        allow(SCMP_SYS(sendto));
    }

    // Load the filter
    int rc = seccomp_load(ctx);
    if (rc < 0) {
        throw std::system_error(-rc, std::system_category(),
                                "seccomp_load failed");
    }
}

}  // namespace virtiofsd
