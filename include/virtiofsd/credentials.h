#pragma once

#include <cstdint>
#include <optional>
#include <vector>

#include "virtiofsd/oslib.h"

namespace virtiofsd {

// RAII guard that restores credentials on destruction
class UnixCredentialsGuard {
public:
    UnixCredentialsGuard(std::optional<oslib::HostUid> reset_uid,
                         std::optional<oslib::HostGid> reset_gid,
                         bool drop_sup_groups);
    ~UnixCredentialsGuard();
    UnixCredentialsGuard(UnixCredentialsGuard&& other) noexcept;
    UnixCredentialsGuard& operator=(UnixCredentialsGuard&&) = delete;
    UnixCredentialsGuard(const UnixCredentialsGuard&) = delete;
    UnixCredentialsGuard& operator=(const UnixCredentialsGuard&) = delete;

private:
    std::optional<oslib::HostUid> reset_uid_;
    std::optional<oslib::HostGid> reset_gid_;
    bool drop_sup_groups_;
    bool moved_ = false;
};

// Temporarily drop a Linux capability
class ScopedCaps {
public:
    explicit ScopedCaps(int capability);
    ~ScopedCaps();
    ScopedCaps(const ScopedCaps&) = delete;
    ScopedCaps& operator=(const ScopedCaps&) = delete;

private:
    int capability_;
    bool was_set_;
};

class UnixCredentials {
public:
    UnixCredentials(oslib::HostUid uid, oslib::HostGid gid);

    void add_supplementary_groups(bool supported,
                                  const std::vector<oslib::HostGid>& gids);

    // Switch to these credentials. Returns guard that restores on destruction.
    [[nodiscard]] UnixCredentialsGuard set();

private:
    oslib::HostUid uid_;
    oslib::HostGid gid_;
    std::vector<oslib::HostGid> sup_gids_;
    bool keep_capability_ = false;
};

}  // namespace virtiofsd
