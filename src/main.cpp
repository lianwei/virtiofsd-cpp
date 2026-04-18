// virtiofsd - virtio-fs device daemon (C++ reimplementation)
//
// This is the main entry point that parses command-line arguments,
// sets up the sandbox, creates the passthrough filesystem, FUSE server,
// and vhost-user backend, then runs the event loop.

#include "virtiofsd/fuse_protocol.h"
#include "virtiofsd/fuse_server.h"
#include "virtiofsd/limits.h"
#include "virtiofsd/passthrough_fs.h"
#include "virtiofsd/read_only.h"
#include "virtiofsd/sandbox.h"
#include "virtiofsd/seccomp.h"
#include "virtiofsd/util.h"
#include "virtiofsd/vhost_user.h"

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstring>

#include <filesystem>
#include <iostream>
#include <memory>
#include <optional>
#include <signal.h>
#include <string>
#include <string_view>
#include <syslog.h>
#include <unistd.h>
#include <vector>

namespace {

constexpr const char* VERSION = VIRTIOFSD_VERSION;
constexpr size_t MAX_TAG_LEN = 36;
constexpr uint64_t DEFAULT_NOFILE = 1000000;

// Global flag set by signal handlers for graceful shutdown
static volatile sig_atomic_t g_received_signal = 0;

extern "C" void handle_shutdown_signal(int sig) {
    g_received_signal = sig;
    // Force exit — matches Rust behavior (calls libc::_exit(1))
    _exit(1);
}


struct Options {
    // Required
    std::string socket_path;
    std::string source;

    // Virtio
    std::string tag = "virtiofsd-cpp";
    uint32_t thread_pool_size = 0;

    // Timeouts
    double entry_timeout = 5.0;
    double attr_timeout = 5.0;

    // Cache
    std::string cache_policy = "auto";  // never, metadata, auto, always

    // Features
    bool writeback = false;
    bool xattr = false;
    bool readdirplus = true;
    bool killpriv_v2 = false;
    bool posix_acl = false;
    bool security_label = false;
    bool allow_direct_io = false;
    bool allow_mmap = false;
    bool announce_submounts = false;
    bool preserve_noatime = false;
    bool migration = false;
    bool print_capabilities = false;

    // Inode file handles: never, prefer, mandatory
    std::string inode_file_handles = "never";

    // Sandbox
    std::string sandbox_mode = "namespace";  // none, chroot, namespace

    // Security
    bool no_seccomp = false;
    std::string modcaps;

    // ID mapping (namespace)
    std::vector<std::string> uid_map;
    std::vector<std::string> gid_map;
    std::string xattr_map;

    // Soft ID mapping (translate)
    std::vector<std::string> translate_uid;
    std::vector<std::string> translate_gid;

    // Migration
    std::string migration_mode = "find-paths";
    std::string migration_on_error = "abort";
    bool migration_verify_handles = false;
    bool migration_confirm_paths = false;

    // Logging
    std::string log_level = "info";
    bool use_syslog = false;

    // Misc
    std::optional<std::string> pid_file;
    bool read_only = false;
    bool help = false;
    bool version = false;
    uint64_t rlimit_nofile = DEFAULT_NOFILE;
    uint64_t guest_fd_limit = UINT64_MAX;
};

void print_usage(const char* prog) {
    std::cerr << "Usage: " << prog << " [OPTIONS]\n"
        << "\n"
        << "Options:\n"
        << "  --socket-path PATH     vhost-user Unix socket path (required)\n"
        << "  --shared-dir PATH      shared directory path (required)\n"
        << "  --tag TAG              virtio-fs tag (default: virtiofsd-cpp)\n"
        << "  --thread-pool-size N   worker thread pool size (default: 0)\n"
        << "  --entry-timeout SECS   entry cache timeout (default: 5.0)\n"
        << "  --attr-timeout SECS    attribute cache timeout (default: 5.0)\n"
        << "  --cache POLICY         cache policy: never, metadata, auto, always (default: auto)\n"
        << "  --writeback            enable writeback caching\n"
        << "  --xattr                enable extended attributes\n"
        << "  --no-readdirplus       disable READDIRPLUS\n"
        << "  --killpriv-v2          enable KILLPRIV_V2\n"
        << "  --posix-acl            enable POSIX ACLs\n"
        << "  --security-label       enable security labels\n"
        << "  --allow-direct-io      allow O_DIRECT passthrough\n"
        << "  --allow-mmap           allow mmap on DIRECT_IO files\n"
        << "  --announce-submounts   announce submounts\n"
        << "  --preserve-noatime     preserve O_NOATIME on opens\n"
        << "  --inode-file-handles M inode file handles: never, prefer, mandatory\n"
        << "  --sandbox MODE         sandbox mode: none, chroot, namespace (default: namespace)\n"
        << "  --no-seccomp           disable seccomp filtering\n"
        << "  --modcaps CAPS         modify capabilities\n"
        << "  --uid-map RULE         UID mapping rule (may be repeated)\n"
        << "  --gid-map RULE         GID mapping rule (may be repeated)\n"
        << "  --translate-uid RULE   soft UID translation rule (may be repeated)\n"
        << "  --translate-gid RULE   soft GID translation rule (may be repeated)\n"
        << "  --xattr-map RULES      xattr mapping rules\n"
        << "  --migration            enable live migration support\n"
        << "  --migration-mode MODE  migration mode: find-paths, file-handles (default: find-paths)\n"
        << "  --migration-on-error M migration error handling: abort, guest-error (default: abort)\n"
        << "  --migration-verify-handles  verify file handles during migration\n"
        << "  --migration-confirm-paths   confirm paths during migration\n"
        << "  --log-level LEVEL      log level: error, warn, info, debug (default: info)\n"
        << "  --syslog               log to syslog\n"
        << "  --pid-file PATH        write PID to file\n"
        << "  --read-only            mount read-only\n"
        << "  --rlimit-nofile N      set RLIMIT_NOFILE (default: 1000000)\n"
        << "  --guest-fd-limit N     max guest file descriptors (default: unlimited)\n"
        << "  --print-capabilities   print capabilities JSON and exit\n"
        << "  --help                 show this help\n"
        << "  --version              show version\n";
}

std::optional<Options> parse_args(int argc, char* argv[]) {
    Options opts;

    for (int i = 1; i < argc; ++i) {
        std::string_view arg = argv[i];

        auto next_arg = [&]() -> std::string {
            if (i + 1 >= argc) {
                std::cerr << "Error: " << arg << " requires an argument\n";
                std::exit(1);
            }
            return argv[++i];
        };

        if (arg == "--socket-path") {
            opts.socket_path = next_arg();
        } else if (arg == "--shared-dir") {
            opts.source = next_arg();
        } else if (arg == "--tag") {
            opts.tag = next_arg();
        } else if (arg == "--thread-pool-size") {
            opts.thread_pool_size = std::stoul(next_arg());
        } else if (arg == "--entry-timeout") {
            opts.entry_timeout = std::stod(next_arg());
        } else if (arg == "--attr-timeout") {
            opts.attr_timeout = std::stod(next_arg());
        } else if (arg == "--cache") {
            opts.cache_policy = next_arg();
        } else if (arg == "--writeback") {
            opts.writeback = true;
        } else if (arg == "--xattr") {
            opts.xattr = true;
        } else if (arg == "--no-readdirplus") {
            opts.readdirplus = false;
        } else if (arg == "--killpriv-v2") {
            opts.killpriv_v2 = true;
        } else if (arg == "--posix-acl") {
            opts.posix_acl = true;
        } else if (arg == "--security-label") {
            opts.security_label = true;
        } else if (arg == "--allow-direct-io") {
            opts.allow_direct_io = true;
        } else if (arg == "--allow-mmap") {
            opts.allow_mmap = true;
        } else if (arg == "--announce-submounts") {
            opts.announce_submounts = true;
        } else if (arg == "--preserve-noatime") {
            opts.preserve_noatime = true;
        } else if (arg == "--inode-file-handles") {
            opts.inode_file_handles = next_arg();
        } else if (arg == "--sandbox") {
            opts.sandbox_mode = next_arg();
        } else if (arg == "--no-seccomp") {
            opts.no_seccomp = true;
        } else if (arg == "--modcaps") {
            opts.modcaps = next_arg();
        } else if (arg == "--uid-map") {
            opts.uid_map.push_back(next_arg());
        } else if (arg == "--gid-map") {
            opts.gid_map.push_back(next_arg());
        } else if (arg == "--xattr-map") {
            opts.xattr_map = next_arg();
        } else if (arg == "--translate-uid") {
            opts.translate_uid.push_back(next_arg());
        } else if (arg == "--translate-gid") {
            opts.translate_gid.push_back(next_arg());
        } else if (arg == "--log-level") {
            opts.log_level = next_arg();
        } else if (arg == "--syslog") {
            opts.use_syslog = true;
        } else if (arg == "--pid-file") {
            opts.pid_file = next_arg();
        } else if (arg == "--read-only") {
            opts.read_only = true;
        } else if (arg == "--rlimit-nofile") {
            opts.rlimit_nofile = std::stoull(next_arg());
        } else if (arg == "--migration") {
            opts.migration = true;
        } else if (arg == "--migration-mode") {
            opts.migration_mode = next_arg();
        } else if (arg == "--migration-on-error") {
            opts.migration_on_error = next_arg();
        } else if (arg == "--migration-verify-handles") {
            opts.migration_verify_handles = true;
        } else if (arg == "--migration-confirm-paths") {
            opts.migration_confirm_paths = true;
        } else if (arg == "--guest-fd-limit") {
            opts.guest_fd_limit = std::stoull(next_arg());
        } else if (arg == "--print-capabilities") {
            opts.print_capabilities = true;
            return opts;
        } else if (arg == "--help" || arg == "-h") {
            opts.help = true;
            return opts;
        } else if (arg == "--version" || arg == "-V") {
            opts.version = true;
            return opts;
        } else {
            std::cerr << "Error: unknown option: " << arg << "\n";
            return std::nullopt;
        }
    }

    return opts;
}

virtiofsd::CachePolicy parse_cache_policy(const std::string& s) {
    if (s == "never") return virtiofsd::CachePolicy::Never;
    if (s == "metadata") return virtiofsd::CachePolicy::Metadata;
    if (s == "auto") return virtiofsd::CachePolicy::Auto;
    if (s == "always") return virtiofsd::CachePolicy::Always;
    std::cerr << "Error: invalid cache policy: " << s << "\n";
    std::exit(1);
}

virtiofsd::InodeFileHandlesMode parse_inode_file_handles(const std::string& s) {
    if (s == "never") return virtiofsd::InodeFileHandlesMode::Never;
    if (s == "prefer") return virtiofsd::InodeFileHandlesMode::Prefer;
    if (s == "mandatory") return virtiofsd::InodeFileHandlesMode::Mandatory;
    std::cerr << "Error: invalid inode-file-handles mode: " << s << "\n";
    std::exit(1);
}

virtiofsd::SandboxMode parse_sandbox_mode(const std::string& s) {
    if (s == "none") return virtiofsd::SandboxMode::None;
    if (s == "chroot") return virtiofsd::SandboxMode::Chroot;
    if (s == "namespace") return virtiofsd::SandboxMode::Namespace;
    std::cerr << "Error: invalid sandbox mode: " << s << "\n";
    std::exit(1);
}

}  // anonymous namespace

int main(int argc, char* argv[]) {
    auto opts_opt = parse_args(argc, argv);
    if (!opts_opt) {
        print_usage(argv[0]);
        return 1;
    }

    auto& opts = *opts_opt;

    if (opts.help) {
        print_usage(argv[0]);
        return 0;
    }

    if (opts.version) {
        std::cout << "virtiofsd (C++) version " << VERSION << "\n";
        return 0;
    }

    if (opts.print_capabilities) {
        std::cout << "{\"type\":\"fs\",\"features\":[\"migrate-precopy\","
                  << "\"separate-options\"]}\n";
        return 0;
    }

    // Validate required arguments
    if (opts.socket_path.empty()) {
        std::cerr << "Error: --socket-path is required\n";
        return 1;
    }
    if (opts.source.empty()) {
        std::cerr << "Error: --shared-dir is required\n";
        return 1;
    }

    // Validate tag length
    if (opts.tag.size() > MAX_TAG_LEN) {
        std::cerr << "Error: tag must be at most " << MAX_TAG_LEN << " characters\n";
        return 1;
    }

    // Set up signal handlers (SIGHUP, SIGTERM → exit)
    struct sigaction sa{};
    sa.sa_handler = handle_shutdown_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGHUP, &sa, nullptr);
    sigaction(SIGTERM, &sa, nullptr);

    // SIGINT (Ctrl+C) left at default action (terminate).


    // Set up syslog if requested
    if (opts.use_syslog) {
        openlog("virtiofsd", LOG_PID | LOG_NDELAY, LOG_DAEMON);
        syslog(LOG_INFO, "virtiofsd starting");
    }

    try {
        // Set RLIMIT_NOFILE
        virtiofsd::setup_rlimit_nofile(std::optional<uint64_t>(opts.rlimit_nofile));

        // Write PID file if requested
        [[maybe_unused]] int pid_file_fd = -1;
        if (opts.pid_file) {
            pid_file_fd = virtiofsd::write_pid_file(opts.pid_file->c_str());
        }

        // Build passthrough filesystem config
        virtiofsd::PassthroughConfig fs_cfg;
        fs_cfg.source = opts.source;
        fs_cfg.tag = opts.tag;
        fs_cfg.entry_timeout = std::chrono::duration_cast<virtiofsd::Duration>(
            std::chrono::duration<double>(opts.entry_timeout));
        fs_cfg.attr_timeout = std::chrono::duration_cast<virtiofsd::Duration>(
            std::chrono::duration<double>(opts.attr_timeout));
        fs_cfg.cache_policy = parse_cache_policy(opts.cache_policy);
        fs_cfg.writeback = opts.writeback;
        // posix_acl, security_label, and xattr_map all imply --xattr
        fs_cfg.xattr = opts.xattr || opts.posix_acl || opts.security_label
                        || !opts.xattr_map.empty();
        fs_cfg.inode_file_handles = parse_inode_file_handles(opts.inode_file_handles);
        fs_cfg.readdirplus = opts.readdirplus;
        fs_cfg.killpriv_v2 = opts.killpriv_v2;
        fs_cfg.posix_acl = opts.posix_acl;
        fs_cfg.security_label = opts.security_label;
        fs_cfg.allow_direct_io = opts.allow_direct_io;
        fs_cfg.allow_mmap = opts.allow_mmap;
        fs_cfg.announce_submounts = opts.announce_submounts;
        fs_cfg.preserve_noatime = opts.preserve_noatime;
        fs_cfg.migration = opts.migration;
        fs_cfg.guest_fd_limit = opts.guest_fd_limit;
        fs_cfg.uid_map_rules = opts.uid_map;
        fs_cfg.gid_map_rules = opts.gid_map;
        fs_cfg.xattr_map_rules = opts.xattr_map;
        fs_cfg.translate_uid_rules = opts.translate_uid;
        fs_cfg.translate_gid_rules = opts.translate_gid;

        // Create the listening socket BEFORE sandbox (chroot makes paths inaccessible)
        // We only need the socket_path for bind; the fd survives chroot.
        int listen_fd = virtiofsd::create_listen_socket(opts.socket_path);

        // Set up sandbox
        virtiofsd::SandboxConfig sandbox_cfg;
        sandbox_cfg.mode = parse_sandbox_mode(opts.sandbox_mode);
        sandbox_cfg.source = opts.source;
        sandbox_cfg.inode_file_handles =
            (opts.inode_file_handles != "never");

        int proc_self_fd = virtiofsd::setup_sandbox(sandbox_cfg);
        (void)proc_self_fd;

        // After sandbox, source is now "/"
        if (sandbox_cfg.mode != virtiofsd::SandboxMode::None) {
            fs_cfg.source = "/";
        }

        // Create filesystem
        std::shared_ptr<virtiofsd::FileSystem> fs =
            std::make_shared<virtiofsd::PassthroughFs>(std::move(fs_cfg));

        // Wrap in read-only if requested
        if (opts.read_only) {
            fs = std::make_shared<virtiofsd::ReadOnlyFs>(std::move(fs));
        }

        // Create FUSE server
        auto server = std::make_shared<virtiofsd::Server>(std::move(fs));

        // Create vhost-user backend with pre-created listening socket
        virtiofsd::VhostUserBackend backend(
            opts.tag, std::move(server), opts.socket_path,
            opts.thread_pool_size);
        backend.set_listen_fd(listen_fd);

        // Enable seccomp (after all initialization that needs blocked syscalls)
        if (!opts.no_seccomp) {
            virtiofsd::enable_seccomp(opts.use_syslog);
        }

        const char* log_msg = "virtiofsd: started";
        if (opts.use_syslog) {
            syslog(LOG_INFO, "%s, socket=%s shared-dir=%s tag=%s",
                   log_msg, opts.socket_path.c_str(),
                   opts.source.c_str(), opts.tag.c_str());
        }
        std::cerr << log_msg << ", socket=" << opts.socket_path
                  << " shared-dir=" << opts.source
                  << " tag=" << opts.tag << "\n";

        backend.run();

        // Connection closed — exit immediately.  Shared memory from QEMU may
        // already be invalid, so running C++ destructors (which access that
        // memory or join worker threads that do) can SIGSEGV.  The OS will
        // reclaim all fds, mmaps, and memory on process exit.
        fprintf(stderr, "vhost-user: shutting down\n");
        if (opts.use_syslog)
            closelog();
        _exit(0);

    } catch (const std::system_error& e) {
        std::cerr << "virtiofsd: fatal error: " << e.what()
                  << " (errno=" << e.code().value() << ")\n";
        if (opts.use_syslog)
            syslog(LOG_ERR, "fatal error: %s (errno=%d)", e.what(), e.code().value());
        return 1;
    } catch (const std::exception& e) {
        std::cerr << "virtiofsd: fatal error: " << e.what() << "\n";
        if (opts.use_syslog)
            syslog(LOG_ERR, "fatal error: %s", e.what());
        return 1;
    }

    if (opts.use_syslog)
        closelog();

    return 0;
}
