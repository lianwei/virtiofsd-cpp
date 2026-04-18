#include "virtiofsd/file_handle.h"

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <system_error>
#include <tuple>

namespace virtiofsd {

namespace {

std::optional<FileHandle> do_name_to_handle(int dirfd, const char* path, int flags) {
    oslib::CFileHandle c_handle{};
    int mount_id = 0;

    try {
        oslib::name_to_handle_at(dirfd, path, c_handle, mount_id, flags);
    } catch (const std::system_error& e) {
        if (e.code().value() == EOPNOTSUPP || e.code().value() == ENOSYS ||
            e.code().value() == EOVERFLOW) {
            return std::nullopt;
        }
        throw;
    }

    FileHandle fh;
    fh.mnt_id = static_cast<MountId>(mount_id);
    fh.handle_type = c_handle.handle_type;
    fh.handle_bytes.assign(c_handle.f_handle,
                           c_handle.f_handle + c_handle.handle_bytes);
    return fh;
}

}  // namespace

std::optional<FileHandle> FileHandle::from_fd(int fd) {
    return do_name_to_handle(fd, "", AT_EMPTY_PATH);
}

std::optional<FileHandle> FileHandle::from_name_at(int dirfd, const char* path) {
    return do_name_to_handle(dirfd, path, 0);
}

bool FileHandle::operator<(const FileHandle& other) const {
    return std::tie(mnt_id, handle_type, handle_bytes) <
           std::tie(other.mnt_id, other.handle_type, other.handle_bytes);
}

bool FileHandle::operator==(const FileHandle& other) const {
    return std::tie(mnt_id, handle_type, handle_bytes) ==
           std::tie(other.mnt_id, other.handle_type, other.handle_bytes);
}

int OpenableFileHandle::open(int flags) const {
    oslib::CFileHandle c_handle{};
    c_handle.handle_bytes = static_cast<unsigned int>(handle.handle_bytes.size());
    c_handle.handle_type = handle.handle_type;
    std::memcpy(c_handle.f_handle, handle.handle_bytes.data(),
                handle.handle_bytes.size());

    return oslib::open_by_handle_at(mount_fd->fd(), c_handle, flags);
}

}  // namespace virtiofsd
