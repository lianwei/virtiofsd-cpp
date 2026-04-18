#include "virtiofsd/limits.h"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <sys/resource.h>
#include <system_error>

namespace virtiofsd {

namespace {

uint64_t read_nr_open() {
    std::ifstream ifs("/proc/sys/fs/nr_open");
    if (!ifs.is_open())
        return 0;
    uint64_t val = 0;
    ifs >> val;
    return val;
}

}  // namespace

uint64_t setup_rlimit_nofile(std::optional<uint64_t> target) {
    uint64_t desired = target.value_or(DEFAULT_NOFILE);

    struct rlimit rl{};
    if (getrlimit(RLIMIT_NOFILE, &rl) != 0)
        throw std::system_error(errno, std::system_category(), "getrlimit");

    // Determine the maximum we are allowed to set
    uint64_t sys_max = read_nr_open();
    if (sys_max == 0)
        sys_max = static_cast<uint64_t>(rl.rlim_max);

    // Cap desired at the system maximum
    if (desired > sys_max)
        desired = sys_max;

    // Try to set both soft and hard to desired
    rl.rlim_cur = static_cast<rlim_t>(desired);
    rl.rlim_max = static_cast<rlim_t>(desired);

    if (setrlimit(RLIMIT_NOFILE, &rl) == 0)
        return desired;

    // Fall back: only raise the soft limit up to the current hard limit
    if (getrlimit(RLIMIT_NOFILE, &rl) != 0)
        throw std::system_error(errno, std::system_category(), "getrlimit");

    uint64_t fallback = (desired < static_cast<uint64_t>(rl.rlim_max))
                            ? desired
                            : static_cast<uint64_t>(rl.rlim_max);
    rl.rlim_cur = static_cast<rlim_t>(fallback);

    if (setrlimit(RLIMIT_NOFILE, &rl) != 0)
        throw std::system_error(errno, std::system_category(), "setrlimit");

    return fallback;
}

}  // namespace virtiofsd
