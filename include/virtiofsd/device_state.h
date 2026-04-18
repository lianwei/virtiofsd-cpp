// SPDX-License-Identifier: Apache-2.0
// Device state migration: preserialization, serialization, and deserialization.

#pragma once

#include "virtiofsd/file_handle.h"
#include "virtiofsd/inode_store.h"
#include "virtiofsd/migration.h"

#include <atomic>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace virtiofsd {

// Forward declarations
class PassthroughFs;
struct HandleData;
using Handle = uint64_t;

// ---------------------------------------------------------------------------
// Migration info for open file handles
// ---------------------------------------------------------------------------

struct HandleMigrationInfo {
    enum class Type : uint8_t {
        OpenInode = 0,  // Handle was opened from an inode
    };
    Type type = Type::OpenInode;
    uint64_t inode = 0;
};

// ---------------------------------------------------------------------------
// Serialized structures (wire format for migration)
// ---------------------------------------------------------------------------

// Per-inode serialized data (fixed-size header followed by variable data)
struct SerializedInode {
    uint64_t fuse_inode;
    uint64_t refcount;
    uint64_t host_inode;
    uint64_t host_dev;
    int64_t  mount_id;
    uint32_t mode;
    uint8_t  location_type;   // InodeLocation::Type as byte
    uint32_t path_len;        // Length of path (for Path type)
    uint32_t handle_len;      // Length of file handle bytes (for FileHandle type)
    int32_t  handle_type;     // File handle type field
    // Followed by: path bytes (path_len)
    // Followed by: file handle bytes (handle_len)
};

// Per-handle serialized data
struct SerializedHandle {
    uint64_t handle_id;
    uint64_t inode;
    uint8_t  source_type;     // HandleMigrationInfo::Type as byte
    int32_t  open_flags;
};

// Top-level serialized state header
struct SerializedStateHeader {
    static constexpr uint32_t MAGIC = 0x56465344;  // "VFSD"
    static constexpr uint32_t VERSION_1 = 1;
    static constexpr uint32_t VERSION_2 = 2;

    uint32_t magic;
    uint32_t version;
    uint64_t negotiated_opts;
    uint32_t num_inodes;
    uint32_t num_handles;
};

// ---------------------------------------------------------------------------
// Migration mode configuration
// ---------------------------------------------------------------------------

enum class MigrationMode {
    FindPaths,    // Find inode paths by traversing filesystem
    FileHandles,  // Use file handles for migration
};

enum class MigrationOnError {
    Abort,       // Abort migration on errors
    GuestError,  // Return errors to guest on missing inodes
};

// ---------------------------------------------------------------------------
// DeviceStateMigration - manages the migration process
// ---------------------------------------------------------------------------

class DeviceStateMigration {
public:
    explicit DeviceStateMigration(PassthroughFs& fs);

    // Phase 1: Preserialization - collect migration info for all inodes
    void prepare(std::atomic<bool>& cancel);

    // Phase 2: Serialize state to bytes
    std::vector<uint8_t> serialize();

    // Phase 3: Deserialize state from bytes and apply
    void deserialize_and_apply(const std::vector<uint8_t>& data);

private:
    // Preserialization strategies
    void preserialization_find_paths(std::atomic<bool>& cancel);
    void preserialization_file_handles();

    // Collect path from /proc/self/fd for an inode
    std::optional<std::string> get_proc_path(int fd);

    // Recursively discover inode paths by traversing the filesystem
    void discover_paths(int dir_fd, const std::string& prefix,
                        std::atomic<bool>& cancel);

    // Compute relative path from source root
    std::optional<std::string> make_relative_path(const std::string& abs_path);

    // Write a single inode to the binary writer
    void serialize_inode(BinaryWriter& w, Inode id,
                         const std::shared_ptr<InodeData>& data);

    // Write a single handle to the binary writer
    void serialize_handle(BinaryWriter& w, Handle handle_id,
                          const std::shared_ptr<struct HandleData>& data);

    // Reconstruct an inode from serialized data
    void reconstruct_inode(BinaryReader& r, uint32_t version);

    // Reconstruct a handle from serialized data
    void reconstruct_handle(BinaryReader& r);

    PassthroughFs& fs_;
};

} // namespace virtiofsd
