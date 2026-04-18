#include "virtiofsd/inode_store.h"

#include <cerrno>
#include <fcntl.h>
#include <stdexcept>
#include <system_error>
#include <tuple>

namespace virtiofsd {

// ---------------------------------------------------------------------------
// InodeIds
// ---------------------------------------------------------------------------

bool InodeIds::operator<(const InodeIds& other) const {
    return std::tie(ino, dev, mnt_id) <
           std::tie(other.ino, other.dev, other.mnt_id);
}

bool InodeIds::operator==(const InodeIds& other) const {
    return std::tie(ino, dev, mnt_id) ==
           std::tie(other.ino, other.dev, other.mnt_id);
}

// ---------------------------------------------------------------------------
// InodeData
// ---------------------------------------------------------------------------

int InodeData::get_fd() const {
    if (auto* gf = std::get_if<GuestFile>(&opener)) {
        return gf->fd();
    }
    if (auto* ofh = std::get_if<OpenableFileHandle>(&opener)) {
        return ofh->open(O_PATH);
    }
    if (auto* ec = std::get_if<std::error_code>(&opener)) {
        throw std::system_error(*ec, "inode has no valid opener");
    }
    throw std::logic_error("InodeData::get_fd: unexpected variant state");
}

// ---------------------------------------------------------------------------
// InodeStore
// ---------------------------------------------------------------------------

std::shared_ptr<InodeData> InodeStore::get(Inode inode) const {
    std::shared_lock lock(mutex_);
    auto it = data_.find(inode);
    if (it != data_.end()) {
        return it->second;
    }
    return nullptr;
}

std::optional<Inode> InodeStore::find_by_ids(const InodeIds& ids) const {
    std::shared_lock lock(mutex_);
    auto it = by_ids_.find(ids);
    if (it != by_ids_.end()) {
        return it->second;
    }
    return std::nullopt;
}

std::optional<Inode> InodeStore::find_by_handle(const FileHandle& handle) const {
    std::shared_lock lock(mutex_);
    auto it = by_handle_.find(handle);
    if (it != by_handle_.end()) {
        return it->second;
    }
    return std::nullopt;
}

std::shared_ptr<InodeData> InodeStore::get_or_insert(
    Inode inode, std::shared_ptr<InodeData> data, const FileHandle* handle) {
    std::unique_lock lock(mutex_);

    // Check if already present by ids
    auto ids_it = by_ids_.find(data->ids);
    if (ids_it != by_ids_.end()) {
        auto existing_it = data_.find(ids_it->second);
        if (existing_it != data_.end()) {
            // Use a compare-exchange loop that refuses to increment from 0:
            // if refcount has already reached 0 the inode is being destroyed,
            // so fall through and insert the new entry instead.
            auto& rc = existing_it->second->refcount;
            uint64_t cur = rc.load(std::memory_order_relaxed);
            while (cur != 0) {
                if (rc.compare_exchange_weak(cur, cur + 1,
                                             std::memory_order_acq_rel)) {
                    return existing_it->second;
                }
            }
            // refcount is 0 — the inode is being evicted; fall through to insert
        }
    }

    // Insert into primary map
    data_[inode] = data;
    by_ids_[data->ids] = inode;

    if (handle) {
        by_handle_[*handle] = inode;
    }

    return data;
}

void InodeStore::forget(Inode inode, uint64_t count) {
    // First try to decrement under shared lock
    {
        std::shared_lock lock(mutex_);
        auto it = data_.find(inode);
        if (it == data_.end()) {
            return;
        }

        auto& refcount = it->second->refcount;
        uint64_t old_val = refcount.load(std::memory_order_relaxed);
        while (true) {
            if (old_val == 0) {
                return;
            }
            uint64_t new_val = (old_val > count) ? old_val - count : 0;
            if (refcount.compare_exchange_weak(old_val, new_val,
                                                std::memory_order_acq_rel)) {
                if (new_val > 0) {
                    return;  // Still referenced
                }
                break;  // Reached zero, need exclusive lock to remove
            }
        }
    }

    // Refcount reached 0 - remove under exclusive lock
    std::unique_lock lock(mutex_);
    auto it = data_.find(inode);
    if (it != data_.end() &&
        it->second->refcount.load(std::memory_order_acquire) == 0) {
        remove_locked(inode);
    }
}

void InodeStore::forget_many(
    const std::vector<std::pair<Inode, uint64_t>>& requests) {
    for (const auto& [inode, count] : requests) {
        forget(inode, count);
    }
}

void InodeStore::remove(Inode inode) {
    std::unique_lock lock(mutex_);
    remove_locked(inode);
}

size_t InodeStore::size() const {
    std::shared_lock lock(mutex_);
    return data_.size();
}

void InodeStore::remove_locked(Inode inode) {
    auto it = data_.find(inode);
    if (it == data_.end()) {
        return;
    }

    by_ids_.erase(it->second->ids);

    // Remove from handle index - need to search since we don't store
    // the handle in InodeData
    for (auto hit = by_handle_.begin(); hit != by_handle_.end(); ++hit) {
        if (hit->second == inode) {
            by_handle_.erase(hit);
            break;
        }
    }

    data_.erase(it);
}

}  // namespace virtiofsd
