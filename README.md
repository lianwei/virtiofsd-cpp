# virtiofsd (C++ Implementation)

A high-performance virtio-fs vhost-user device backend daemon, reimplemented in C++20 from the
[Rust virtiofsd](https://gitlab.com/virtio-fs/virtiofsd) (v1.13.3). It enables filesystem sharing
between a host and a guest VM via the FUSE protocol over virtio transport.

## Overview

Virtiofsd listens on a **vhost-user Unix socket** for connections from a hypervisor (QEMU/KVM),
receives **FUSE protocol requests** from the guest kernel via **virtio queues**, translates them
into **host filesystem syscalls** on a shared directory, and returns FUSE responses back to the
guest.

| Property             | Value                                        |
|----------------------|----------------------------------------------|
| FUSE protocol        | 7.38 (min 7.27)                              |
| Transport            | vhost-user over Unix socket                  |
| Virtio queues        | 2 (1 high-priority + 1 request)              |
| Max queue size       | 32768 entries                                |
| Thread pool          | Configurable (0 = synchronous)               |
| Sandbox modes        | namespace, chroot, none                      |
| Seccomp              | ~120 allowed syscalls                        |
| Cache policies       | auto, always, never, metadata                |
| Migration modes      | find-paths, file-handles                     |
| C++ standard         | C++20                                        |
| Lines of code        | ~11,169 (22 headers + 22 source files)       |

---

## Architecture

```
┌───────────────────────────────────────────────────────────────┐
│                          GUEST VM                             │
│   Guest Kernel  →  FUSE Client  →  virtio-fs driver           │
└─────────────────────────┬─────────────────────────────────────┘
                          │  virtio queues (shared memory)
                          ▼
┌───────────────────────────────────────────────────────────────┐
│                      VIRTIOFSD (Host)                         │
│                                                               │
│  ┌────────────┐   ┌─────────────┐   ┌──────────────────────┐ │
│  │ vhost-user │──▶│ FUSE Server │──▶│  Passthrough FS      │ │
│  │ Backend    │   │ (Dispatcher)│   │  (FileSystem impl)   │ │
│  │            │   │             │   │                      │ │
│  │ - Queues   │   │ - Decode op │   │ - Inode store        │ │
│  │ - Mem map  │   │ - Route     │   │ - Handle store       │ │
│  │ - Threads  │   │ - Encode    │   │ - Credentials        │ │
│  │ - Migrate  │   │   response  │   │ - Xattr mapping      │ │
│  └────────────┘   └─────────────┘   │ - ID mapping         │ │
│                                      └──────────┬───────────┘ │
│  ┌────────────┐   ┌─────────────┐               ▼             │
│  │ Sandbox    │   │ Seccomp     │    ┌──────────────────────┐ │
│  │ (ns/chroot)│   │ Filter      │    │ Host Filesystem      │ │
│  └────────────┘   └─────────────┘    │ (shared directory)   │ │
│                                       └──────────────────────┘ │
└───────────────────────────────────────────────────────────────┘
```

### Request Processing Pipeline

```
QEMU ──[vhost-user msg]──▶ VhostUserBackend::handle_message()
                                    │
                           (kick eventfd)
                                    ▼
                           VhostUserBackend::process_queue()
                                    │
                           (parse descriptor chain)
                                    ▼
                           Server::handle_message()
                                    │
                           (decode FUSE opcode)
                                    ▼
                           PassthroughFs::<operation>()
                                    │
                           (switch credentials, syscall)
                                    ▼
                           (encode FUSE reply)
                                    │
                           (write to used ring, signal guest)
```

---

## Software Structure

```
virtiofsd-c++/
├── CMakeLists.txt                        # Build system
├── README.md                             # This file
├── include/virtiofsd/                    # Public headers (22 files, ~3,422 lines)
│   ├── fuse_protocol.h                   # FUSE wire-format structs & constants (854 lines)
│   ├── fuse_server.h                     # FUSE request dispatcher (Server class)
│   ├── filesystem.h                      # FileSystem abstract interface (38 methods, 249 lines)
│   ├── passthrough_fs.h                  # PassthroughFs: main filesystem implementation (324 lines)
│   ├── vhost_user.h                      # Vhost-user backend (VhostUserBackend class, 303 lines)
│   ├── descriptor_utils.h                # Zero-copy scatter-gather I/O (Reader/Writer, 208 lines)
│   ├── inode_store.h                     # Triple-indexed inode store with refcounting
│   ├── file_handle.h                     # name_to_handle_at / open_by_handle_at wrappers
│   ├── credentials.h                     # Per-thread UID/GID/umask RAII guards
│   ├── id_map.h                          # Namespace UID/GID mapping (269 lines)
│   ├── soft_idmap.h                      # Application-level ID translation engine
│   ├── xattr_map.h                       # Extended attribute name mapping rules
│   ├── device_state.h                    # Live migration serialize/deserialize (140 lines)
│   ├── migration.h                       # Migration trait (SerializableFileSystem)
│   ├── sandbox.h                         # Namespace/chroot sandbox setup
│   ├── seccomp.h                         # Seccomp BPF filter (~120 allowed syscalls)
│   ├── oslib.h                           # Linux syscall wrappers & typed UID/GID (163 lines)
│   ├── read_dir.h                        # getdents64 directory reader
│   ├── read_only.h                       # Read-only filesystem wrapper (131 lines)
│   ├── mount_fd.h                        # Mount point file descriptor tracking
│   ├── guest_fd_limit.h                  # Guest file descriptor semaphore
│   ├── limits.h                          # RLIMIT_NOFILE management
│   └── util.h                            # PID file, sfork, capability helpers
├── src/                                  # Implementation files (22 files, ~7,747 lines)
│   ├── main.cpp                          # Entry point, CLI, signal handling, syslog (474 lines)
│   ├── passthrough_fs.cpp                # All 38 FileSystem operations (1,602 lines)
│   ├── fuse_server.cpp                   # FUSE opcode dispatch (1,205 lines)
│   ├── vhost_user.cpp                    # Vhost-user protocol + virtqueue processing (1,224 lines)
│   ├── descriptor_utils.cpp              # Virtio descriptor chain processing (236 lines)
│   ├── device_state.cpp                  # Migration serialization/deserialization (520 lines)
│   ├── inode_store.cpp                   # Inode store with CAS-loop refcounting
│   ├── credentials.cpp                   # Credential switching via raw syscalls
│   ├── sandbox.cpp                       # Mount namespace / chroot / pivot_root (263 lines)
│   ├── seccomp.cpp                       # Seccomp syscall allowlist (SCMP_ACT_KILL_PROCESS)
│   ├── id_map.cpp                        # UID/GID map rule parsing
│   ├── soft_idmap.cpp                    # Soft ID mapping with interval trees
│   ├── xattr_map.cpp                     # Xattr mapping rule parser & translator
│   ├── file_handle.cpp                   # File handle syscall wrappers (EOVERFLOW-safe)
│   ├── mount_fd.cpp                      # /proc/self/mountinfo parsing
│   ├── read_dir.cpp                      # Raw getdents64 syscall wrapper
│   ├── read_only.cpp                     # Read-only delegation wrapper (230 lines)
│   ├── guest_fd_limit.cpp                # FD counting semaphore
│   ├── oslib.cpp                         # openat2, renameat2, statx wrappers (297 lines)
│   ├── migration.cpp                     # Migration trait stubs
│   ├── limits.cpp                        # setrlimit wrapper
│   └── util.cpp                          # PID file, sfork, capabilities
└── build/                                # Build output (generated)
```

### Module Dependency Graph

```
main.cpp
  ├── sandbox ──────── oslib, id_map, util
  ├── seccomp ──────── libseccomp
  ├── limits ───────── libc
  ├── vhost_user
  │   ├── fuse_server
  │   │   ├── filesystem (abstract interface)
  │   │   ├── fuse_protocol (wire format)
  │   │   └── descriptor_utils ── oslib
  │   └── (epoll, eventfd, mmap)
  └── passthrough_fs
      ├── credentials ──── oslib, libcap-ng
      ├── file_handle ──── oslib, mount_fd
      ├── inode_store ──── file_handle
      ├── xattr_map
      ├── soft_idmap
      ├── id_map
      ├── read_dir
      ├── guest_fd_limit
      ├── read_only
      └── device_state ─── migration
```

---

## Implementation Details

### Key Design Decisions

| Aspect | Approach |
|--------|----------|
| Error handling | `throw std::system_error(errno, ...)` — FUSE handlers catch and convert to error replies |
| Wire-format structs | `__attribute__((packed))` for zero-copy decode |
| Credentials | Per-thread switching via raw `syscall(SYS_setresuid)` — never libc `setresuid()` |
| UID/GID types | Strongly-typed wrappers (`HostUid`, `GuestUid`, etc.) prevent mixing at compile time |
| Inode store | Triple-indexed: by FUSE inode ID, by host (dev,ino), by file handle |
| Refcounting | Atomic CAS loops on hot path; refuses to increment from 0 (no resurrection bug) |
| I/O | Zero-copy via `preadv2` / `pwritev2` with scatter-gather through virtio descriptor chains |
| Symlinks | `readlinkat(fd, "")` on O_PATH fd — correctly reads target, not the symlink's own path |
| RAII guards | `ScopedCreds` (uid/gid), `ScopedCaps` (capabilities), `ScopedUmask` |
| Seccomp | ~120 allowed syscalls; `SCMP_ACT_KILL_PROCESS` on violation; `SYS_sendto` for syslog |
| POSIX ACL | Requires `POSIX_ACL \| DONT_MASK \| SETXATTR_EXT` together; fails EPROTO if not all supported |
| kill_priv | Drops `CAP_FSETID` on write; clears `security.capability` xattr on `O_TRUNC` |
| Sandbox | `pivot_root` skipped if shared dir is already the root (same dev+ino guard) |
| Migration | Two strategies: FindPaths (filesystem walk) and FileHandles (kernel file handles) |

### FUSE Operations (38 methods)

The `FileSystem` interface defines all operations:
`lookup`, `forget`, `batch_forget`, `getattr`, `setattr`, `readlink`,
`mknod`, `mkdir`, `unlink`, `rmdir`, `symlink`, `rename`, `link`,
`open`, `read`, `write`, `flush`, `release`, `fsync`, `opendir`,
`readdir`, `readdirplus`, `releasedir`, `fsyncdir`, `statfs`,
`setxattr`, `getxattr`, `listxattr`, `removexattr`, `access`,
`create`, `fallocate`, `lseek`, `copy_file_range`,
`init`, `destroy`, `ioctl`, `getlk/setlk`.

### Sandbox Modes

- **namespace** (default): Creates a new mount namespace, user namespace, and PID namespace.
  Uses `pivot_root` to isolate the process to the shared directory. Supports UID/GID mappings
  via `newuidmap`/`newgidmap`.
- **chroot**: Uses `chroot()` to restrict filesystem access.
- **none**: No isolation (for debugging only).

### Cache Policies

| Policy     | Regular files       | Directories          |
|------------|---------------------|----------------------|
| `never`    | `FOPEN_DIRECT_IO`   | `FOPEN_DIRECT_IO`   |
| `metadata` | `FOPEN_DIRECT_IO`   | `FOPEN_KEEP_CACHE`  |
| `auto`     | (no flags)          | (no flags)           |
| `always`   | `FOPEN_KEEP_CACHE`  | `FOPEN_KEEP_CACHE + FOPEN_CACHE_DIR` |

---

## Building

### Prerequisites

- **Compiler**: GCC 13+ or Clang 16+ with C++20 support
- **CMake**: 3.20+
- **libcap-ng-dev**: Linux capabilities library
- **libseccomp-dev**: Seccomp BPF filter library

On Ubuntu/Debian:

```bash
sudo apt install build-essential cmake libcap-ng-dev libseccomp-dev pkg-config
```

### Compile

```bash
mkdir build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Release
make -j$(nproc)
```

The binary is produced at `build/virtiofsd`.

### Verify

```bash
./virtiofsd --version
./virtiofsd --print-capabilities
./virtiofsd --help
```

---

## Testing with QEMU

### Prerequisites

- **QEMU** 5.0+ with vhost-user-fs support
- A Linux guest VM image (kernel 5.4+ with `virtiofs` module)
- A shared directory on the host

### Step 1: Prepare the Shared Directory

```bash
mkdir -p /tmp/shared
echo "Hello from host" > /tmp/shared/hello.txt
```

### Step 2: Start virtiofsd

```bash
sudo ./virtiofsd \
    --socket-path /tmp/vfsd.sock \
    --shared-dir /tmp/shared \
    --cache auto \
    --xattr \
    --sandbox namespace
```

The daemon prints:

```
vhost-user: listening on /tmp/vfsd.sock
virtiofsd: started, socket=/tmp/vfsd.sock shared-dir=/tmp/shared tag=virtiofsd-cpp
```

It now waits for QEMU to connect.

### Step 3: Start QEMU

In another terminal:

```bash
qemu-system-x86_64 \
    -m 2G -smp 2 -enable-kvm \
    -object memory-backend-memfd,id=mem,size=2G,share=on \
    -numa node,memdev=mem \
    -chardev socket,id=char0,path=/tmp/vfsd.sock \
    -device vhost-user-fs-pci,chardev=char0,tag=myfs \
    -drive file=your-vm.qcow2,if=virtio \
    -nographic
```

> **Note**: The `memory-backend-memfd` with `share=on` is required for vhost-user to
> share memory between QEMU and virtiofsd.

### Step 4: Mount Inside the Guest

Once the guest boots, mount the virtio-fs filesystem:

```bash
# Load the virtiofs kernel module (if not built-in)
modprobe virtiofs

# Mount using the tag specified in the QEMU command
mount -t virtiofs myfs /mnt

# Verify
cat /mnt/hello.txt    # Should print: Hello from host
ls -la /mnt/
```

### Step 5: Test File Operations

Inside the guest:

```bash
# Basic read/write
echo "Hello from guest" > /mnt/guest.txt
cat /mnt/guest.txt

# Create directories
mkdir /mnt/testdir
touch /mnt/testdir/file1 /mnt/testdir/file2
ls -la /mnt/testdir/

# Symlinks
ln -s /mnt/hello.txt /mnt/link.txt
readlink /mnt/link.txt

# Extended attributes (if started with --xattr)
setfattr -n user.test -v "value" /mnt/hello.txt
getfattr -n user.test /mnt/hello.txt

# Permissions
chmod 755 /mnt/guest.txt
chown nobody:nogroup /mnt/guest.txt
```

On the host, verify the files appear in `/tmp/shared/`.

### Stress Testing

Inside the guest:

```bash
# fio - random I/O benchmark
fio --name=test --rw=randwrite --bs=4k --size=64M \
    --numjobs=4 --directory=/mnt --group_reporting

# Bonnie++ - filesystem benchmark
bonnie++ -d /mnt -u root -s 256

# Compile a project on the shared mount
cd /mnt && git clone <some-repo> && cd <repo> && make -j$(nproc)
```

### POSIX Compliance Testing

```bash
# pjdfstest - POSIX filesystem test suite
git clone https://github.com/pjd/pjdfstest.git
cd pjdfstest && autoreconf -ifs && ./configure && make
cd /mnt && prove -r /path/to/pjdfstest/tests

# xfstests - Linux filesystem test suite (gold standard)
export TEST_DEV=myfs TEST_DIR=/mnt FSTYP=virtiofs
cd /path/to/xfstests && ./check -g quick
```

### Comparing with Rust virtiofsd

Run the same workload against both the Rust `virtiofsd` and this C++ build:

```bash
# Terminal 1: Rust version
/path/to/rust/virtiofsd --socket-path /tmp/vfsd-rust.sock --shared-dir /tmp/shared

# Terminal 1 (alternative): C++ version
./virtiofsd --socket-path /tmp/vfsd-cpp.sock --shared-dir /tmp/shared
```

Compare file permissions, timestamps, xattr behavior, and error handling under the same
QEMU guest workload.

---

## Common Options

```bash
# Read-only export
sudo ./virtiofsd --socket-path /tmp/vfsd.sock --shared-dir /data --read-only

# With writeback cache (higher performance, less consistency)
sudo ./virtiofsd --socket-path /tmp/vfsd.sock --shared-dir /data \
    --cache always --writeback

# With POSIX ACLs and security labels
sudo ./virtiofsd --socket-path /tmp/vfsd.sock --shared-dir /data \
    --posix-acl --security-label --xattr

# With file handle support (survives host file renames)
sudo ./virtiofsd --socket-path /tmp/vfsd.sock --shared-dir /data \
    --inode-file-handles prefer

# With UID/GID mapping
sudo ./virtiofsd --socket-path /tmp/vfsd.sock --shared-dir /data \
    --uid-map "0:1000:1" --gid-map "0:1000:1"

# Without sandbox (debugging)
./virtiofsd --socket-path /tmp/vfsd.sock --shared-dir /tmp/shared \
    --sandbox none --no-seccomp

# With syslog logging
sudo ./virtiofsd --socket-path /tmp/vfsd.sock --shared-dir /data --syslog

# With live migration support
sudo ./virtiofsd --socket-path /tmp/vfsd.sock --shared-dir /data \
    --migration --migration-mode find-paths
```

---

## Security Model

1. **Sandbox isolation**: By default, virtiofsd creates a new mount namespace and
   `pivot_root`s into the shared directory. The daemon cannot access any files outside it.

2. **Seccomp filtering**: After initialization, a strict seccomp BPF filter is applied
   that only allows ~120 syscalls needed for normal operation. Any other syscall triggers
   immediate process termination (`SCMP_ACT_KILL_PROCESS`).

3. **Credential switching**: All filesystem operations are performed with the guest's
   UID/GID credentials. Per-thread switching via raw `syscall(SYS_setresuid)` ensures
   threads don't interfere with each other.

4. **Capabilities**: The daemon drops all capabilities except those needed for operation
   (e.g., `CAP_FSETID` for preserving setuid bits during xattr operations).

---

## License

This project is dual-licensed under **Apache-2.0 AND BSD-3-Clause** (matching the
original Rust implementation). See [LICENSE-APACHE](LICENSE-APACHE) and
[LICENSE-BSD](LICENSE-BSD) for full texts.
