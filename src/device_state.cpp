// SPDX-License-Identifier: Apache-2.0
// Device state migration implementation.

#include "virtiofsd/device_state.h"
#include "virtiofsd/passthrough_fs.h"

#include <cerrno>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace virtiofsd {

// ===========================================================================
// DeviceStateMigration
// ===========================================================================

DeviceStateMigration::DeviceStateMigration(PassthroughFs& fs) : fs_(fs) {}

// ---------------------------------------------------------------------------
// Phase 1: Preserialization
// ---------------------------------------------------------------------------

void DeviceStateMigration::prepare(std::atomic<bool>& cancel) {
    auto mode = fs_.cfg_.migration
                    ? MigrationMode::FindPaths
                    : MigrationMode::FindPaths;

    switch (mode) {
    case MigrationMode::FindPaths:
        preserialization_find_paths(cancel);
        break;
    case MigrationMode::FileHandles:
        preserialization_file_handles();
        break;
    }
}

void DeviceStateMigration::preserialization_find_paths(
    std::atomic<bool>& cancel) {
    // Mark root inode
    auto root = fs_.inodes_.get(fuse::ROOT_ID);
    if (root) {
        std::lock_guard lock(root->migration_mutex);
        InodeMigrationInfo info;
        info.location.type = InodeLocation::Type::RootNode;
        root->migration_info = std::move(info);
    }

    // Walk the filesystem tree from root to discover paths for all inodes.
    // Get root fd via the inode store.
    if (root) {
        int root_fd = root->get_fd();
        // dup so discover_paths can work independently
        int walk_fd = ::openat(root_fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (walk_fd >= 0) {
            discover_paths(walk_fd, "", cancel);
            ::close(walk_fd);
        }
    }

    // For any remaining inodes without migration info, try /proc/self/fd
    fs_.inodes_.for_each([&](Inode id, const std::shared_ptr<InodeData>& data) {
        if (cancel.load(std::memory_order_relaxed)) return;

        std::lock_guard lock(data->migration_mutex);
        if (data->migration_info.has_value()) return;

        auto path = get_proc_path(data->get_fd());
        if (path) {
            auto rel = make_relative_path(*path);
            if (rel) {
                InodeMigrationInfo info;
                info.location.type = InodeLocation::Type::Path;
                info.location.path = std::move(*rel);
                data->migration_info = std::move(info);
                return;
            }
        }

        // Could not resolve — mark invalid
        InodeMigrationInfo info;
        info.location.type = InodeLocation::Type::Invalid;
        data->migration_info = std::move(info);
    });
}

void DeviceStateMigration::preserialization_file_handles() {
    fs_.inodes_.for_each([&](Inode id, const std::shared_ptr<InodeData>& data) {
        std::lock_guard lock(data->migration_mutex);
        if (data->migration_info.has_value()) return;

        if (id == fuse::ROOT_ID) {
            InodeMigrationInfo info;
            info.location.type = InodeLocation::Type::RootNode;
            data->migration_info = std::move(info);
            return;
        }

        auto fh = FileHandle::from_fd(data->get_fd());
        if (fh) {
            InodeMigrationInfo info;
            info.location.type = InodeLocation::Type::FileHandle;
            info.location.file_handle = std::move(*fh);
            info.location.mount_id = static_cast<int>(data->ids.mnt_id);
            data->migration_info = std::move(info);
        } else {
            InodeMigrationInfo info;
            info.location.type = InodeLocation::Type::Invalid;
            data->migration_info = std::move(info);
        }
    });
}

std::optional<std::string> DeviceStateMigration::get_proc_path(int fd) {
    char buf[PATH_MAX];
    char link_path[64];
    std::snprintf(link_path, sizeof(link_path), "/proc/self/fd/%d", fd);
    ssize_t len = ::readlink(link_path, buf, sizeof(buf) - 1);
    if (len < 0) return std::nullopt;
    buf[len] = '\0';
    // readlink on deleted files appends " (deleted)"
    std::string result(buf, static_cast<size_t>(len));
    if (result.find(" (deleted)") != std::string::npos) {
        return std::nullopt;
    }
    return result;
}

std::optional<std::string> DeviceStateMigration::make_relative_path(
    const std::string& abs_path) {
    const auto& source = fs_.cfg_.source;
    if (source.empty()) return std::nullopt;

    // abs_path should start with source
    if (abs_path.size() < source.size()) return std::nullopt;
    if (abs_path.compare(0, source.size(), source) != 0) return std::nullopt;

    if (abs_path.size() == source.size()) {
        return std::string();  // root itself
    }
    if (abs_path[source.size()] == '/') {
        return abs_path.substr(source.size() + 1);
    }
    return std::nullopt;
}

void DeviceStateMigration::discover_paths(
    int dir_fd, const std::string& prefix,
    std::atomic<bool>& cancel) {

    // Use fdopendir on a dup'd fd (fdopendir takes ownership)
    int dup_fd = ::dup(dir_fd);
    if (dup_fd < 0) return;

    DIR* dir = ::fdopendir(dup_fd);
    if (!dir) {
        ::close(dup_fd);
        return;
    }

    struct dirent* entry;
    while ((entry = ::readdir(dir)) != nullptr) {
        if (cancel.load(std::memory_order_relaxed)) break;

        // Skip . and ..
        if (entry->d_name[0] == '.' &&
            (entry->d_name[1] == '\0' ||
             (entry->d_name[1] == '.' && entry->d_name[2] == '\0'))) {
            continue;
        }

        struct stat st{};
        if (::fstatat(dir_fd, entry->d_name, &st,
                      AT_SYMLINK_NOFOLLOW) < 0) {
            continue;
        }

        std::string child_path = prefix.empty()
            ? std::string(entry->d_name)
            : prefix + "/" + entry->d_name;

        // Check if this inode is in our store
        InodeIds ids;
        ids.ino = st.st_ino;
        ids.dev = st.st_dev;
        // mnt_id isn't easily available from fstatat, leave as 0
        // The match is done on (ino, dev) which is sufficient for find_paths

        auto maybe_inode = fs_.inodes_.find_by_ids(ids);
        if (maybe_inode) {
            auto inode_data = fs_.inodes_.get(*maybe_inode);
            if (inode_data) {
                std::lock_guard lock(inode_data->migration_mutex);
                if (!inode_data->migration_info.has_value()) {
                    InodeMigrationInfo info;
                    info.location.type = InodeLocation::Type::Path;
                    info.location.path = child_path;
                    inode_data->migration_info = std::move(info);
                }
            }
        }

        // Recurse into directories
        if (S_ISDIR(st.st_mode)) {
            int child_fd = ::openat(dir_fd, entry->d_name,
                                    O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (child_fd >= 0) {
                discover_paths(child_fd, child_path, cancel);
                ::close(child_fd);
            }
        }
    }

    ::closedir(dir);
}

// ---------------------------------------------------------------------------
// Phase 2: Serialization
// ---------------------------------------------------------------------------

void DeviceStateMigration::serialize_inode(
    BinaryWriter& w, Inode id, const std::shared_ptr<InodeData>& data) {
    std::lock_guard lock(data->migration_mutex);

    auto loc_type = InodeLocation::Type::Invalid;
    std::string path;
    std::vector<uint8_t> handle_bytes;
    int32_t handle_type = 0;

    if (data->migration_info.has_value()) {
        const auto& info = *data->migration_info;
        loc_type = info.location.type;

        if (loc_type == InodeLocation::Type::Path) {
            path = info.location.path;
        } else if (loc_type == InodeLocation::Type::FileHandle &&
                   info.location.file_handle.has_value()) {
            handle_bytes = info.location.file_handle->handle_bytes;
            handle_type = info.location.file_handle->handle_type;
        }
    }

    // Write fixed fields
    w.write_u64(id);
    w.write_u64(data->refcount.load(std::memory_order_relaxed));
    w.write_u64(data->ids.ino);
    w.write_u64(data->ids.dev);
    w.write_i64(static_cast<int64_t>(data->ids.mnt_id));
    w.write_u32(data->mode);
    w.write_u8(static_cast<uint8_t>(loc_type));
    w.write_u32(static_cast<uint32_t>(path.size()));
    w.write_u32(static_cast<uint32_t>(handle_bytes.size()));
    w.write_i32(handle_type);

    // Write variable-length data
    if (!path.empty()) {
        for (auto c : path) w.write_u8(static_cast<uint8_t>(c));
    }
    if (!handle_bytes.empty()) {
        for (auto b : handle_bytes) w.write_u8(b);
    }
}

void DeviceStateMigration::serialize_handle(
    BinaryWriter& w, Handle handle_id,
    const std::shared_ptr<HandleData>& data) {
    w.write_u64(handle_id);
    w.write_u64(data->inode);
    w.write_u8(static_cast<uint8_t>(HandleMigrationInfo::Type::OpenInode));

    // Determine open flags from the file if available
    int32_t flags = 0;
    // We don't easily have the original flags; store 0
    w.write_i32(flags);
}

std::vector<uint8_t> DeviceStateMigration::serialize() {
    BinaryWriter w;

    // Count inodes and handles
    uint32_t num_inodes = 0;
    fs_.inodes_.for_each([&](Inode, const std::shared_ptr<InodeData>&) {
        ++num_inodes;
    });

    uint32_t num_handles = 0;
    {
        std::shared_lock lock(fs_.handles_mutex_);
        num_handles = static_cast<uint32_t>(fs_.handles_.size());
    }

    // Write header
    w.write_u32(SerializedStateHeader::MAGIC);
    w.write_u32(SerializedStateHeader::VERSION_2);
    w.write_u64(0);  // negotiated_opts — TODO: store from init()
    w.write_u32(num_inodes);
    w.write_u32(num_handles);

    // Serialize each inode
    fs_.inodes_.for_each([&](Inode id, const std::shared_ptr<InodeData>& data) {
        serialize_inode(w, id, data);
    });

    // Serialize each handle
    {
        std::shared_lock lock(fs_.handles_mutex_);
        for (const auto& [hid, hdata] : fs_.handles_) {
            serialize_handle(w, hid, hdata);
        }
    }

    return w.finish();
}

// ---------------------------------------------------------------------------
// Phase 3: Deserialization
// ---------------------------------------------------------------------------

void DeviceStateMigration::reconstruct_inode(BinaryReader& r, uint32_t version) {
    uint64_t fuse_inode = r.read_u64();
    uint64_t refcount   = r.read_u64();
    uint64_t host_inode = r.read_u64();
    uint64_t host_dev   = r.read_u64();
    int64_t  mount_id   = r.read_i64();
    uint32_t mode       = r.read_u32();
    uint8_t  loc_type   = r.read_u8();
    uint32_t path_len   = r.read_u32();
    uint32_t handle_len = r.read_u32();
    int32_t  handle_type = r.read_i32();

    // Read variable data
    std::string path;
    if (path_len > 0) {
        path.resize(path_len);
        for (uint32_t i = 0; i < path_len; ++i) {
            path[i] = static_cast<char>(r.read_u8());
        }
    }

    std::vector<uint8_t> handle_bytes;
    if (handle_len > 0) {
        handle_bytes.resize(handle_len);
        for (uint32_t i = 0; i < handle_len; ++i) {
            handle_bytes[i] = r.read_u8();
        }
    }

    auto location_type = static_cast<InodeLocation::Type>(loc_type);

    // Root inode: update existing root entry's refcount
    if (location_type == InodeLocation::Type::RootNode) {
        auto root = fs_.inodes_.get(fuse::ROOT_ID);
        if (root) {
            root->refcount.store(refcount, std::memory_order_relaxed);
        }
        return;
    }

    // Create new inode data
    auto data = std::make_shared<InodeData>();
    data->inode = fuse_inode;
    data->refcount.store(refcount, std::memory_order_relaxed);
    data->ids.ino = host_inode;
    data->ids.dev = host_dev;
    data->ids.mnt_id = static_cast<MountId>(mount_id);
    data->mode = mode;

    bool opened = false;

    if (location_type == InodeLocation::Type::Path && !path.empty()) {
        // Open via path relative to root
        auto root = fs_.inodes_.get(fuse::ROOT_ID);
        if (root) {
            int root_fd = root->get_fd();
            int fd = ::openat(root_fd, path.c_str(),
                              O_PATH | O_NOFOLLOW | O_CLOEXEC);
            if (fd >= 0) {
                if (fs_.fd_semaphore_) {
                    data->opener = fs_.fd_semaphore_->allocate(fd);
                } else {
                    data->opener = GuestFile(fd, nullptr);
                }
                data->file_or_handle = FileOrHandle::File;
                opened = true;
            }
        }
    } else if (location_type == InodeLocation::Type::FileHandle &&
               !handle_bytes.empty()) {
        // Reconstruct via file handle
        FileHandle fh;
        fh.mnt_id = static_cast<MountId>(mount_id);
        fh.handle_type = handle_type;
        fh.handle_bytes = std::move(handle_bytes);

        if (fs_.mount_fds_) {
            auto mount_fd = fs_.mount_fds_->get(fh.mnt_id);
            if (mount_fd) {
                OpenableFileHandle ofh;
                ofh.handle = std::move(fh);
                ofh.mount_fd = std::move(mount_fd);

                data->file_or_handle = FileOrHandle::Handle;
                data->opener = std::move(ofh);
                opened = true;
            }
        }
    }

    if (!opened) {
        // Store an error code for this inode
        data->opener = std::make_error_code(std::errc::no_such_file_or_directory);
    }

    // Update next_inode_ if needed
    uint64_t expected = fs_.next_inode_.load(std::memory_order_relaxed);
    while (fuse_inode >= expected &&
           !fs_.next_inode_.compare_exchange_weak(
               expected, fuse_inode + 1, std::memory_order_relaxed)) {
    }

    // Insert into inode store
    fs_.inodes_.get_or_insert(fuse_inode, std::move(data));
}

void DeviceStateMigration::reconstruct_handle(BinaryReader& r) {
    uint64_t handle_id  = r.read_u64();
    uint64_t inode      = r.read_u64();
    uint8_t  source     = r.read_u8();
    int32_t  open_flags = r.read_i32();
    (void)source;
    (void)open_flags;

    auto hdata = std::make_shared<HandleData>();
    hdata->inode = inode;

    // Try to open the inode to create a real file handle
    auto inode_data = fs_.inodes_.get(inode);
    if (inode_data) {
        try {
            int flags = O_RDWR | O_CLOEXEC;
            int fd = fs_.open_inode_raw(*inode_data, flags);
            if (fd < 0) {
                // Fallback to O_RDONLY
                fd = fs_.open_inode_raw(*inode_data, O_RDONLY | O_CLOEXEC);
            }
            if (fd >= 0) {
                if (fs_.fd_semaphore_) {
                    auto gf = fs_.fd_semaphore_->allocate(fd);
                    auto vf = std::make_shared<HandleData::ValidFile>(
                        std::move(gf));
                    hdata->file_or_error = std::move(vf);
                } else {
                    auto gf = GuestFile(fd, nullptr);
                    auto vf = std::make_shared<HandleData::ValidFile>(
                        std::move(gf));
                    hdata->file_or_error = std::move(vf);
                }
            } else {
                hdata->file_or_error =
                    std::make_error_code(std::errc::no_such_file_or_directory);
            }
        } catch (...) {
            hdata->file_or_error =
                std::make_error_code(std::errc::no_such_file_or_directory);
        }
    } else {
        hdata->file_or_error =
            std::make_error_code(std::errc::no_such_file_or_directory);
    }

    // Update next_handle_ if needed
    uint64_t expected = fs_.next_handle_.load(std::memory_order_relaxed);
    while (handle_id >= expected &&
           !fs_.next_handle_.compare_exchange_weak(
               expected, handle_id + 1, std::memory_order_relaxed)) {
    }

    fs_.insert_handle(handle_id, std::move(hdata));
}

void DeviceStateMigration::deserialize_and_apply(
    const std::vector<uint8_t>& data) {
    BinaryReader r(data);

    // Read and validate header
    uint32_t magic = r.read_u32();
    if (magic != SerializedStateHeader::MAGIC) {
        throw std::system_error(EINVAL, std::generic_category(),
                                "migration: bad magic");
    }

    uint32_t version = r.read_u32();
    if (version != SerializedStateHeader::VERSION_1 &&
        version != SerializedStateHeader::VERSION_2) {
        throw std::system_error(EINVAL, std::generic_category(),
                                "migration: unsupported version");
    }

    uint64_t negotiated_opts = r.read_u64();
    (void)negotiated_opts;  // TODO: apply negotiated options

    uint32_t num_inodes = r.read_u32();
    uint32_t num_handles = r.read_u32();

    // Reconstruct inodes
    for (uint32_t i = 0; i < num_inodes; ++i) {
        reconstruct_inode(r, version);
    }

    // Reconstruct handles
    for (uint32_t i = 0; i < num_handles; ++i) {
        reconstruct_handle(r);
    }
}

} // namespace virtiofsd
