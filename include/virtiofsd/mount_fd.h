#pragma once

#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string>
#include <unordered_map>

namespace virtiofsd {

using MountId = uint64_t;

class MountFds;

class MountFd {
public:
    MountFd(MountId mount_id, int fd, std::weak_ptr<MountFds> parent);
    ~MountFd();
    MountFd(const MountFd&) = delete;
    MountFd& operator=(const MountFd&) = delete;

    int fd() const { return fd_; }
    MountId mount_id() const { return mount_id_; }

private:
    MountId mount_id_;
    int fd_;
    std::weak_ptr<MountFds> parent_;
};

class MountFds : public std::enable_shared_from_this<MountFds> {
public:
    MountFds(int mountinfo_fd, std::optional<std::string> mount_prefix);

    // Get or create FD for given mount ID
    std::shared_ptr<MountFd> get(MountId mount_id);

    // Remove entry (called by MountFd destructor)
    void remove(MountId mount_id);

private:
    std::string find_mount_path(MountId mount_id);

    mutable std::shared_mutex mutex_;
    std::unordered_map<MountId, std::weak_ptr<MountFd>> map_;
    int mountinfo_fd_;
    std::optional<std::string> mount_prefix_;
};

}  // namespace virtiofsd
