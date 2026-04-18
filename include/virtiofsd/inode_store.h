#pragma once

#include <atomic>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string>
#include <system_error>
#include <variant>
#include <vector>

#include "virtiofsd/file_handle.h"
#include "virtiofsd/guest_fd_limit.h"

namespace virtiofsd {

using Inode = uint64_t;

struct InodeIds {
    uint64_t ino = 0;
    uint64_t dev = 0;
    MountId mnt_id = 0;

    bool operator<(const InodeIds& other) const;
    bool operator==(const InodeIds& other) const;
};

enum class FileOrHandle { File, Handle, Invalid };

// Where an inode can be found for migration
struct InodeLocation {
    enum class Type : uint8_t {
        RootNode  = 0,  // The root inode
        Path      = 1,  // Found by path relative to root
        FileHandle = 2, // Found by file handle
        Invalid   = 3,  // Could not determine location
    };

    Type type = Type::Invalid;
    std::string path;                           // For Path type
    std::optional<FileHandle> file_handle;      // For FileHandle type
    int mount_id = 0;                           // For FileHandle type
};

// Migration info for an inode, collected during preserialization
struct InodeMigrationInfo {
    InodeLocation location;
    std::optional<FileHandle> file_handle_backup;  // Optional file handle backup
};

struct InodeData {
    Inode inode = 0;
    FileOrHandle file_or_handle = FileOrHandle::File;

    // The actual file - either O_PATH fd or openable file handle
    std::variant<std::error_code, GuestFile, OpenableFileHandle> opener;

    std::atomic<uint64_t> refcount{0};
    InodeIds ids;
    uint32_t mode = 0;

    std::mutex migration_mutex;
    std::optional<InodeMigrationInfo> migration_info;

    // Get an fd for this inode (open O_PATH or open_by_handle_at)
    int get_fd() const;

    // Non-copyable, non-movable due to atomics and mutex
    InodeData() = default;
    InodeData(const InodeData&) = delete;
    InodeData& operator=(const InodeData&) = delete;
};

class InodeStore {
public:
    InodeStore() = default;

    // Lookup by FUSE inode ID
    std::shared_ptr<InodeData> get(Inode inode) const;

    // Find by host identifiers
    std::optional<Inode> find_by_ids(const InodeIds& ids) const;

    // Find by file handle
    std::optional<Inode> find_by_handle(const FileHandle& handle) const;

    // Insert or get existing. Returns the existing or newly inserted data.
    std::shared_ptr<InodeData> get_or_insert(
        Inode inode, std::shared_ptr<InodeData> data,
        const FileHandle* handle = nullptr);

    // Decrement refcount, remove if reaches 0
    void forget(Inode inode, uint64_t count);
    void forget_many(const std::vector<std::pair<Inode, uint64_t>>& requests);

    // Remove entry completely
    void remove(Inode inode);

    // Count of tracked inodes
    size_t size() const;

    // Iterate all inodes (for migration)
    template <typename F>
    void for_each(F&& func) const {
        std::shared_lock lock(mutex_);
        for (const auto& [id, data] : data_) {
            func(id, data);
        }
    }

private:
    void remove_locked(Inode inode);

    mutable std::shared_mutex mutex_;
    std::map<Inode, std::shared_ptr<InodeData>> data_;
    std::map<InodeIds, Inode> by_ids_;
    std::map<FileHandle, Inode> by_handle_;
};

}  // namespace virtiofsd
