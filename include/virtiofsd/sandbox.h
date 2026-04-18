#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include <sys/types.h>

namespace virtiofsd {

// UID mapping entry for user namespace
struct NsUidMapEntry {
    uint32_t inside_uid;
    uint32_t outside_uid;
    uint32_t count;
};

// GID mapping entry for user namespace
struct NsGidMapEntry {
    uint32_t inside_gid;
    uint32_t outside_gid;
    uint32_t count;
};

enum class SandboxMode {
    None,       // No sandboxing (for development/testing)
    Namespace,  // Use mount namespace + pivot_root (most secure, default)
    Chroot,     // Use chroot (fallback when namespaces unavailable)
};

struct SandboxConfig {
    SandboxMode mode = SandboxMode::Namespace;
    std::string source;                // shared directory path
    std::string proc_path = "/proc";   // path to /proc
    bool inode_file_handles = false;   // whether file handles are used
    std::vector<NsUidMapEntry> uid_map;  // UID mappings for user namespace
    std::vector<NsGidMapEntry> gid_map;  // GID mappings for user namespace
};

// Set up the sandbox. Must be called before starting the FUSE server.
// Returns the fd to /proc/self/fd inside the sandbox.
// Throws std::system_error on failure.
int setup_sandbox(const SandboxConfig& config);

// Setup namespace sandbox (unshare + pivot_root)
int setup_namespace_sandbox(const SandboxConfig& config);

// Setup chroot sandbox
int setup_chroot_sandbox(const SandboxConfig& config);

// Set up UID/GID mappings in user namespace.
// Uses newuidmap/newgidmap for complex mappings, direct writes for simple ones.
void setup_id_mappings(const std::vector<NsUidMapEntry>& uid_map,
                       const std::vector<NsGidMapEntry>& gid_map,
                       pid_t pid);

}  // namespace virtiofsd
