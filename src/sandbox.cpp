#include "virtiofsd/sandbox.h"

#include <cerrno>
#include <cstring>
#include <string>
#include <system_error>
#include <vector>

#include <fcntl.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

namespace virtiofsd {

namespace {

[[noreturn]] void throw_errno(const char* what) {
    throw std::system_error(errno, std::system_category(), what);
}

// Wrapper for pivot_root syscall (not exposed by glibc)
int pivot_root(const char* new_root, const char* put_old) {
    return static_cast<int>(syscall(SYS_pivot_root, new_root, put_old));
}

// Create directory and all parent components as needed
void ensure_directory(const std::string& path) {
    if (path.empty())
        return;

    // Walk through path components and create each one
    std::string partial;
    for (size_t i = 0; i < path.size(); ++i) {
        partial.push_back(path[i]);
        if (path[i] == '/' || i == path.size() - 1) {
            if (partial != "/") {
                if (mkdir(partial.c_str(), 0755) < 0 && errno != EEXIST)
                    throw_errno(("mkdir: " + partial).c_str());
            }
        }
    }
}

// Open /proc/self/fd and return the file descriptor
int open_proc_self_fd(const std::string& proc_path) {
    std::string path = proc_path + "/self/fd";
    int fd = open(path.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0)
        throw_errno(("open " + path).c_str());
    return fd;
}

// Check if two paths refer to the same filesystem root (dev+ino match)
struct MountInfo { dev_t dev; ino_t ino; };

static MountInfo get_mount_info(const char* path) {
    struct stat st {};
    if (::stat(path, &st) < 0)
        throw_errno(("stat: " + std::string(path)).c_str());
    return {st.st_dev, st.st_ino};
}

}  // namespace

void setup_id_mappings(const std::vector<NsUidMapEntry>& uid_map,
                       const std::vector<NsGidMapEntry>& gid_map,
                       pid_t pid) {
    uid_t current_uid = getuid();
    gid_t current_gid = getgid();

    // UID mapping
    if (!uid_map.empty()) {
        if (uid_map.size() == 1 &&
            uid_map[0].outside_uid == current_uid &&
            uid_map[0].count <= 1) {
            // Simple case: write directly to uid_map
            std::string map_str = std::to_string(uid_map[0].inside_uid) + " " +
                                  std::to_string(uid_map[0].outside_uid) + " " +
                                  std::to_string(uid_map[0].count) + "\n";
            std::string path = "/proc/" + std::to_string(pid) + "/uid_map";
            int fd = open(path.c_str(), O_WRONLY);
            if (fd < 0)
                throw_errno(("open " + path).c_str());
            ssize_t ret = write(fd, map_str.c_str(), map_str.size());
            close(fd);
            if (ret < 0)
                throw_errno("write uid_map");
        } else {
            // Complex case: use newuidmap
            std::vector<std::string> args = {"newuidmap", std::to_string(pid)};
            for (const auto& entry : uid_map) {
                args.push_back(std::to_string(entry.inside_uid));
                args.push_back(std::to_string(entry.outside_uid));
                args.push_back(std::to_string(entry.count));
            }
            pid_t child = fork();
            if (child < 0)
                throw_errno("fork for newuidmap");
            if (child == 0) {
                std::vector<char*> argv;
                for (auto& a : args)
                    argv.push_back(a.data());
                argv.push_back(nullptr);
                execvp("newuidmap", argv.data());
                _exit(1);
            }
            int status;
            waitpid(child, &status, 0);
            if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
                throw std::system_error(EINVAL, std::system_category(),
                                        "newuidmap failed");
        }
    }

    // GID mapping
    if (!gid_map.empty()) {
        if (gid_map.size() == 1 &&
            gid_map[0].outside_gid == current_gid &&
            gid_map[0].count <= 1) {
            // Simple case: deny setgroups, then write directly to gid_map
            std::string setgroups_path = "/proc/" + std::to_string(pid) +
                                         "/setgroups";
            int sgfd = open(setgroups_path.c_str(), O_WRONLY);
            if (sgfd >= 0) {
                write(sgfd, "deny", 4);
                close(sgfd);
            }

            std::string map_str = std::to_string(gid_map[0].inside_gid) + " " +
                                  std::to_string(gid_map[0].outside_gid) + " " +
                                  std::to_string(gid_map[0].count) + "\n";
            std::string path = "/proc/" + std::to_string(pid) + "/gid_map";
            int fd = open(path.c_str(), O_WRONLY);
            if (fd < 0)
                throw_errno(("open " + path).c_str());
            ssize_t ret = write(fd, map_str.c_str(), map_str.size());
            close(fd);
            if (ret < 0)
                throw_errno("write gid_map");
        } else {
            // Complex case: use newgidmap
            std::vector<std::string> args = {"newgidmap", std::to_string(pid)};
            for (const auto& entry : gid_map) {
                args.push_back(std::to_string(entry.inside_gid));
                args.push_back(std::to_string(entry.outside_gid));
                args.push_back(std::to_string(entry.count));
            }
            pid_t child = fork();
            if (child < 0)
                throw_errno("fork for newgidmap");
            if (child == 0) {
                std::vector<char*> argv;
                for (auto& a : args)
                    argv.push_back(a.data());
                argv.push_back(nullptr);
                execvp("newgidmap", argv.data());
                _exit(1);
            }
            int status;
            waitpid(child, &status, 0);
            if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
                throw std::system_error(EINVAL, std::system_category(),
                                        "newgidmap failed");
        }
    }
}

int setup_namespace_sandbox(const SandboxConfig& config) {
    // 1. Set up user namespace ID mappings if configured
    if (!config.uid_map.empty() || !config.gid_map.empty()) {
        setup_id_mappings(config.uid_map, config.gid_map, getpid());
    }

    // 2. Create a new mount namespace
    if (unshare(CLONE_NEWNS) < 0)
        throw_errno("unshare(CLONE_NEWNS)");

    // 2. Make all mounts private to prevent propagation
    if (mount("", "/", "", MS_REC | MS_PRIVATE, nullptr) < 0)
        throw_errno("mount MS_REC|MS_PRIVATE /");

    // 3. Bind-mount the shared directory to a temporary location for pivot_root.
    //    pivot_root requires new_root to be a mount point, so we bind-mount
    //    the source directory onto itself.
    if (mount(config.source.c_str(), config.source.c_str(), "",
              MS_BIND | MS_REC, nullptr) < 0)
        throw_errno(("bind mount " + config.source).c_str());

    // 4. Mount /proc inside the new root so we can access /proc/self/fd
    std::string proc_mount = config.source + "/proc";
    ensure_directory(proc_mount);
    if (mount("proc", proc_mount.c_str(), "proc",
              MS_NOSUID | MS_NODEV | MS_NOEXEC, nullptr) < 0)
        throw_errno("mount proc");

    // 5. pivot_root: switch to the new root.
    // Skip pivot_root if the shared directory is already the current root
    // (same dev+ino) to avoid EBUSY or EINVAL errors.
    std::string old_root = config.source + "/.pivot_old";
    ensure_directory(old_root);

    auto old_info = get_mount_info("/");
    auto new_info = get_mount_info(config.source.c_str());
    bool same_root = (old_info.dev == new_info.dev && old_info.ino == new_info.ino);

    if (!same_root) {
        if (pivot_root(config.source.c_str(), old_root.c_str()) < 0)
            throw_errno("pivot_root");

        if (chdir("/") < 0)
            throw_errno("chdir /");

        // Unmount old root filesystem
        if (umount2("/.pivot_old", MNT_DETACH) < 0)
            throw_errno("umount2 old root");

        if (rmdir("/.pivot_old") < 0)
            throw_errno("rmdir /.pivot_old");
    } else {
        // Already at the right root — just chdir and remove the temp dir
        if (chdir(config.source.c_str()) < 0)
            throw_errno("chdir source");
        ::rmdir(old_root.c_str());
    }

    // 6. Open /proc/self/fd inside the new root
    return open_proc_self_fd("/proc");
}

int setup_chroot_sandbox(const SandboxConfig& config) {
    // Open /proc/self/fd before chroot since it won't be accessible after
    int proc_fd = open_proc_self_fd(config.proc_path);

    if (chroot(config.source.c_str()) < 0)
        throw_errno(("chroot " + config.source).c_str());

    if (chdir("/") < 0)
        throw_errno("chdir /");

    return proc_fd;
}

int setup_sandbox(const SandboxConfig& config) {
    switch (config.mode) {
    case SandboxMode::Namespace:
        return setup_namespace_sandbox(config);
    case SandboxMode::Chroot:
        return setup_chroot_sandbox(config);
    case SandboxMode::None:
        return open_proc_self_fd(config.proc_path);
    }

    // Unreachable, but silences compiler warnings
    throw std::system_error(EINVAL, std::system_category(),
                            "invalid sandbox mode");
}

}  // namespace virtiofsd
