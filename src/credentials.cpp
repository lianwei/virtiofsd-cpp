#include "virtiofsd/credentials.h"

#include <cap-ng.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace virtiofsd {

// ---------------------------------------------------------------------------
// UnixCredentialsGuard
// ---------------------------------------------------------------------------

UnixCredentialsGuard::UnixCredentialsGuard(
    std::optional<oslib::HostUid> reset_uid,
    std::optional<oslib::HostGid> reset_gid, bool drop_sup_groups)
    : reset_uid_(reset_uid),
      reset_gid_(reset_gid),
      drop_sup_groups_(drop_sup_groups) {}

UnixCredentialsGuard::~UnixCredentialsGuard() {
    if (moved_) {
        return;
    }

    // Restore in reverse order: uid first, then sup groups, then gid
    if (reset_uid_) {
        oslib::seteffuid(*reset_uid_);
    }
    if (drop_sup_groups_) {
        oslib::dropsupgroups();
    }
    if (reset_gid_) {
        oslib::seteffgid(*reset_gid_);
    }
}

UnixCredentialsGuard::UnixCredentialsGuard(UnixCredentialsGuard&& other) noexcept
    : reset_uid_(other.reset_uid_),
      reset_gid_(other.reset_gid_),
      drop_sup_groups_(other.drop_sup_groups_),
      moved_(false) {
    other.moved_ = true;
}

// ---------------------------------------------------------------------------
// ScopedCaps
// ---------------------------------------------------------------------------

ScopedCaps::ScopedCaps(int capability) : capability_(capability), was_set_(false) {
    capng_get_caps_process();
    was_set_ = capng_have_capability(CAPNG_EFFECTIVE, capability) != 0;
    if (was_set_) {
        capng_update(CAPNG_DROP, CAPNG_EFFECTIVE, capability);
        capng_apply(CAPNG_SELECT_CAPS);
    }
}

ScopedCaps::~ScopedCaps() {
    if (was_set_) {
        capng_get_caps_process();
        capng_update(CAPNG_ADD, CAPNG_EFFECTIVE, capability_);
        capng_apply(CAPNG_SELECT_CAPS);
    }
}

// ---------------------------------------------------------------------------
// UnixCredentials
// ---------------------------------------------------------------------------

UnixCredentials::UnixCredentials(oslib::HostUid uid, oslib::HostGid gid)
    : uid_(uid), gid_(gid) {}

void UnixCredentials::add_supplementary_groups(
    bool supported, const std::vector<oslib::HostGid>& gids) {
    if (supported) {
        sup_gids_ = gids;
    }
}

UnixCredentialsGuard UnixCredentials::set() {
    // Save current effective UID and GID
    auto old_euid = oslib::HostUid(static_cast<uint32_t>(geteuid()));
    auto old_egid = oslib::HostGid(static_cast<uint32_t>(getegid()));

    std::optional<oslib::HostUid> reset_uid;
    std::optional<oslib::HostGid> reset_gid;
    bool drop_sup = false;

    // Change GID first (need privileges that may be lost after UID change)
    if (!(gid_ == old_egid)) {
        oslib::seteffgid(gid_);
        reset_gid = old_egid;
    }

    // Set supplementary groups if configured
    if (!sup_gids_.empty()) {
        oslib::setsupgroups(sup_gids_.data(), sup_gids_.size());
        drop_sup = true;
    }

    // Change UID last
    if (!(uid_ == old_euid)) {
        oslib::seteffuid(uid_);
        reset_uid = old_euid;
    }

    return UnixCredentialsGuard(reset_uid, reset_gid, drop_sup);
}

}  // namespace virtiofsd
