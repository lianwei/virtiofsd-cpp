#include "virtiofsd/util.h"

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <linux/capability.h>
#include <signal.h>
#include <sstream>
#include <stdexcept>
#include <sys/file.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <system_error>
#include <unistd.h>

#include <cap-ng.h>

namespace virtiofsd {

namespace {

[[noreturn]] void throw_errno(const char* what) {
    throw std::system_error(errno, std::system_category(), what);
}

// Parse a triplet from ":inside:outside:count:" format
void parse_id_triplet(const std::string& s, uint32_t& inside,
                      uint32_t& outside, uint32_t& count) {
    if (s.empty() || s.front() != ':' || s.back() != ':')
        throw std::invalid_argument("id map must be in :inside:outside:count: format");

    // Strip leading and trailing ':'
    std::string inner = s.substr(1, s.size() - 2);
    std::istringstream iss(inner);
    std::string token;

    if (!std::getline(iss, token, ':'))
        throw std::invalid_argument("missing inside id");
    inside = static_cast<uint32_t>(std::stoul(token));

    if (!std::getline(iss, token, ':'))
        throw std::invalid_argument("missing outside id");
    outside = static_cast<uint32_t>(std::stoul(token));

    if (!std::getline(iss, token, ':'))
        throw std::invalid_argument("missing count");
    count = static_cast<uint32_t>(std::stoul(token));
}

}  // namespace

// ---------------------------------------------------------------------------
// PID file
// ---------------------------------------------------------------------------

int write_pid_file(const char* path) {
    int fd = open(path, O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
    if (fd < 0)
        throw_errno("open pid file");

    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        throw_errno("flock pid file");
    }

    if (ftruncate(fd, 0) != 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        throw_errno("ftruncate pid file");
    }

    char buf[32];
    int len = snprintf(buf, sizeof(buf), "%d\n", static_cast<int>(getpid()));
    ssize_t written = write(fd, buf, static_cast<size_t>(len));
    if (written < 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        throw_errno("write pid file");
    }

    // Keep fd open to maintain the lock
    return fd;
}

// ---------------------------------------------------------------------------
// sfork
// ---------------------------------------------------------------------------

pid_t sfork() {
    pid_t parent_pid = getpid();
    pid_t pid = fork();

    if (pid < 0)
        throw_errno("fork");

    if (pid == 0) {
        // Child: request SIGKILL when parent dies
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0)
            throw_errno("prctl PR_SET_PDEATHSIG");

        // Verify the parent is still alive using pidfd_open
        long pidfd = syscall(SYS_pidfd_open, parent_pid, 0);
        if (pidfd < 0) {
            // Parent already dead, exit
            _exit(1);
        }
        close(static_cast<int>(pidfd));
    }

    return pid;
}

// ---------------------------------------------------------------------------
// wait_for_child
// ---------------------------------------------------------------------------

[[noreturn]] void wait_for_child(pid_t pid) {
    int status = 0;
    while (true) {
        pid_t ret = waitpid(pid, &status, 0);
        if (ret == pid)
            break;
        if (ret < 0 && errno != EINTR)
            throw_errno("waitpid");
    }

    // Drop all capabilities
    drop_capabilities();

    if (WIFEXITED(status))
        _exit(WEXITSTATUS(status));
    else if (WIFSIGNALED(status))
        _exit(128 + WTERMSIG(status));
    else
        _exit(1);
}

// ---------------------------------------------------------------------------
// Capability helpers
// ---------------------------------------------------------------------------

void add_cap_to_eff(int cap) {
    if (capng_update(CAPNG_ADD, CAPNG_EFFECTIVE, cap) != 0)
        throw std::runtime_error("capng_update failed for cap " + std::to_string(cap));
    if (capng_apply(CAPNG_SELECT_CAPS) != 0)
        throw std::runtime_error("capng_apply failed");
}

void drop_capabilities() {
    capng_clear(CAPNG_SELECT_BOTH);

    // Retain the minimum set of capabilities needed by virtiofsd
    static const int keep_caps[] = {
        CAP_CHOWN,
        CAP_DAC_OVERRIDE,
        CAP_FOWNER,
        CAP_FSETID,
        CAP_SETGID,
        CAP_SETUID,
        CAP_MKNOD,
        CAP_SETFCAP,
    };

    for (int cap : keep_caps) {
        if (capng_update(CAPNG_ADD,
                         static_cast<capng_type_t>(CAPNG_EFFECTIVE | CAPNG_PERMITTED),
                         cap) != 0)
            throw std::runtime_error("capng_update failed");
    }

    if (capng_apply(CAPNG_SELECT_CAPS) != 0)
        throw std::runtime_error("capng_apply failed");
}

// ---------------------------------------------------------------------------
// ID map parsing
// ---------------------------------------------------------------------------

NsUidMap parse_uid_map(const std::string& s) {
    NsUidMap map{};
    parse_id_triplet(s, map.inside, map.outside, map.count);
    return map;
}

NsGidMap parse_gid_map(const std::string& s) {
    NsGidMap map{};
    parse_id_triplet(s, map.inside, map.outside, map.count);
    return map;
}

}  // namespace virtiofsd
