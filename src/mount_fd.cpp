#include "virtiofsd/mount_fd.h"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <sstream>
#include <stdexcept>
#include <system_error>
#include <unistd.h>

namespace virtiofsd {

namespace {

[[noreturn]] void throw_errno(const char* what) {
    throw std::system_error(errno, std::system_category(), what);
}

// Read the full contents of a file descriptor (re-seeking to beginning)
std::string read_fd_contents(int fd) {
    if (lseek(fd, 0, SEEK_SET) < 0)
        throw_errno("lseek mountinfo");

    std::string result;
    char buf[4096];
    while (true) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR)
                continue;
            throw_errno("read mountinfo");
        }
        if (n == 0)
            break;
        result.append(buf, static_cast<size_t>(n));
    }
    return result;
}

// Unescape octal sequences in mountinfo paths (e.g. \040 for space)
std::string unescape_mountinfo(const std::string& s) {
    std::string result;
    result.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '\\' && i + 3 < s.size() &&
            s[i + 1] >= '0' && s[i + 1] <= '3' &&
            s[i + 2] >= '0' && s[i + 2] <= '7' &&
            s[i + 3] >= '0' && s[i + 3] <= '7') {
            char c = static_cast<char>(
                ((s[i + 1] - '0') << 6) |
                ((s[i + 2] - '0') << 3) |
                (s[i + 3] - '0'));
            result.push_back(c);
            i += 3;
        } else {
            result.push_back(s[i]);
        }
    }
    return result;
}

}  // namespace

// ---------------------------------------------------------------------------
// MountFd
// ---------------------------------------------------------------------------

MountFd::MountFd(MountId mount_id, int fd, std::weak_ptr<MountFds> parent)
    : mount_id_(mount_id), fd_(fd), parent_(std::move(parent)) {}

MountFd::~MountFd() {
    if (fd_ >= 0)
        close(fd_);
    if (auto p = parent_.lock())
        p->remove(mount_id_);
}

// ---------------------------------------------------------------------------
// MountFds
// ---------------------------------------------------------------------------

MountFds::MountFds(int mountinfo_fd, std::optional<std::string> mount_prefix)
    : mountinfo_fd_(mountinfo_fd),
      mount_prefix_(std::move(mount_prefix)) {}

std::shared_ptr<MountFd> MountFds::get(MountId mount_id) {
    {
        std::shared_lock lock(mutex_);
        auto it = map_.find(mount_id);
        if (it != map_.end()) {
            auto sp = it->second.lock();
            if (sp)
                return sp;
        }
    }

    // Need to create a new entry
    std::string path = find_mount_path(mount_id);
    int fd = open(path.c_str(), O_PATH | O_CLOEXEC);
    if (fd < 0)
        throw_errno(("open mount path: " + path).c_str());

    auto mfd = std::make_shared<MountFd>(mount_id, fd,
                                          weak_from_this());

    std::unique_lock lock(mutex_);
    map_[mount_id] = mfd;
    return mfd;
}

void MountFds::remove(MountId mount_id) {
    std::unique_lock lock(mutex_);
    map_.erase(mount_id);
}

std::string MountFds::find_mount_path(MountId mount_id) {
    std::string contents = read_fd_contents(mountinfo_fd_);
    std::istringstream stream(contents);
    std::string line;

    // mountinfo format (per line):
    // mount_id parent_id major:minor root mount_point options ... - fs_type source super_options
    while (std::getline(stream, line)) {
        std::istringstream ls(line);
        uint64_t mid = 0;
        ls >> mid;
        if (!ls || mid != mount_id)
            continue;

        // Skip parent_id, major:minor, root
        std::string skip;
        ls >> skip >> skip >> skip;

        std::string mount_point;
        ls >> mount_point;
        if (mount_point.empty())
            continue;

        mount_point = unescape_mountinfo(mount_point);

        if (mount_prefix_.has_value())
            return mount_prefix_.value() + mount_point;
        return mount_point;
    }

    throw std::runtime_error("mount ID " + std::to_string(mount_id) +
                             " not found in /proc/self/mountinfo");
}

}  // namespace virtiofsd
