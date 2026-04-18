#pragma once

// FUSE protocol structures, opcodes, constants, and bitflags.
// Direct C++ translation of the Rust virtiofsd fuse.rs (FUSE 7.38).
// All structs are packed POD types suitable for zero-copy wire format.

#include <cstdint>
#include <cstring>

namespace virtiofsd::fuse {

// ---------------------------------------------------------------------------
// Version constants
// ---------------------------------------------------------------------------
inline constexpr uint32_t KERNEL_VERSION           = 7;
inline constexpr uint32_t KERNEL_MINOR_VERSION     = 38;
inline constexpr uint32_t MIN_KERNEL_MINOR_VERSION = 27;
inline constexpr uint64_t ROOT_ID                  = 1;

// ---------------------------------------------------------------------------
// Buffer / size constants
// ---------------------------------------------------------------------------
inline constexpr uint32_t FUSE_BUFFER_HEADER_SIZE = 0x1000;
inline constexpr uint32_t MAX_BUFFER_SIZE         = 1u << 20;  // 1 MiB
inline constexpr uint32_t FUSE_MIN_READ_BUFFER    = 8192;

// Compat size constants
inline constexpr size_t FUSE_COMPAT_ENTRY_OUT_SIZE  = 120;
inline constexpr size_t FUSE_COMPAT_ATTR_OUT_SIZE   = 96;
inline constexpr size_t FUSE_COMPAT_MKNOD_IN_SIZE   = 8;
inline constexpr size_t FUSE_COMPAT_WRITE_IN_SIZE   = 24;
inline constexpr size_t FUSE_COMPAT_STATFS_SIZE     = 48;
inline constexpr size_t FUSE_COMPAT_INIT_OUT_SIZE   = 8;
inline constexpr size_t FUSE_COMPAT_22_INIT_OUT_SIZE = 24;

// ---------------------------------------------------------------------------
// Setattr valid flags (FATTR_*)
// ---------------------------------------------------------------------------
inline constexpr uint32_t FATTR_MODE          = 1u << 0;
inline constexpr uint32_t FATTR_UID           = 1u << 1;
inline constexpr uint32_t FATTR_GID           = 1u << 2;
inline constexpr uint32_t FATTR_SIZE          = 1u << 3;
inline constexpr uint32_t FATTR_ATIME         = 1u << 4;
inline constexpr uint32_t FATTR_MTIME         = 1u << 5;
inline constexpr uint32_t FATTR_FH            = 1u << 6;
inline constexpr uint32_t FATTR_ATIME_NOW     = 1u << 7;
inline constexpr uint32_t FATTR_MTIME_NOW     = 1u << 8;
inline constexpr uint32_t FATTR_LOCKOWNER     = 1u << 9;
inline constexpr uint32_t FATTR_CTIME         = 1u << 10;
inline constexpr uint32_t FATTR_KILL_SUIDGID  = 1u << 11;

// ---------------------------------------------------------------------------
// Open option flags (FOPEN_*)
// ---------------------------------------------------------------------------
inline constexpr uint32_t FOPEN_DIRECT_IO            = 1u << 0;
inline constexpr uint32_t FOPEN_KEEP_CACHE           = 1u << 1;
inline constexpr uint32_t FOPEN_NONSEEKABLE          = 1u << 2;
inline constexpr uint32_t FOPEN_CACHE_DIR            = 1u << 3;
inline constexpr uint32_t FOPEN_STREAM               = 1u << 4;
inline constexpr uint32_t FOPEN_NOFLUSH              = 1u << 5;
inline constexpr uint32_t FOPEN_PARALLEL_DIRECT_WRITES = 1u << 6;
inline constexpr uint32_t FOPEN_PASSTHROUGH          = 1u << 7;

// ---------------------------------------------------------------------------
// FsOptions / INIT feature flags (64-bit)
// ---------------------------------------------------------------------------
inline constexpr uint64_t ASYNC_READ             = 1ULL << 0;
inline constexpr uint64_t POSIX_LOCKS            = 1ULL << 1;
inline constexpr uint64_t FILE_OPS               = 1ULL << 2;
inline constexpr uint64_t ATOMIC_O_TRUNC         = 1ULL << 3;
inline constexpr uint64_t EXPORT_SUPPORT         = 1ULL << 4;
inline constexpr uint64_t BIG_WRITES             = 1ULL << 5;
inline constexpr uint64_t DONT_MASK              = 1ULL << 6;
inline constexpr uint64_t SPLICE_WRITE           = 1ULL << 7;
inline constexpr uint64_t SPLICE_MOVE            = 1ULL << 8;
inline constexpr uint64_t SPLICE_READ            = 1ULL << 9;
inline constexpr uint64_t FLOCK_LOCKS            = 1ULL << 10;
inline constexpr uint64_t HAS_IOCTL_DIR          = 1ULL << 11;
inline constexpr uint64_t AUTO_INVAL_DATA        = 1ULL << 12;
inline constexpr uint64_t DO_READDIRPLUS         = 1ULL << 13;
inline constexpr uint64_t READDIRPLUS_AUTO       = 1ULL << 14;
inline constexpr uint64_t ASYNC_DIO              = 1ULL << 15;
inline constexpr uint64_t WRITEBACK_CACHE        = 1ULL << 16;
inline constexpr uint64_t NO_OPEN_SUPPORT        = 1ULL << 17;
inline constexpr uint64_t PARALLEL_DIROPS        = 1ULL << 18;
inline constexpr uint64_t HANDLE_KILLPRIV        = 1ULL << 19;
inline constexpr uint64_t POSIX_ACL              = 1ULL << 20;
inline constexpr uint64_t ABORT_ERROR            = 1ULL << 21;
inline constexpr uint64_t MAX_PAGES              = 1ULL << 22;
inline constexpr uint64_t CACHE_SYMLINKS         = 1ULL << 23;
inline constexpr uint64_t NO_OPENDIR_SUPPORT     = 1ULL << 24;
inline constexpr uint64_t EXPLICIT_INVAL_DATA    = 1ULL << 25;
inline constexpr uint64_t MAP_ALIGNMENT          = 1ULL << 26;
inline constexpr uint64_t SUBMOUNTS              = 1ULL << 27;
inline constexpr uint64_t HANDLE_KILLPRIV_V2     = 1ULL << 28;
inline constexpr uint64_t SETXATTR_EXT           = 1ULL << 29;
inline constexpr uint64_t INIT_EXT               = 1ULL << 30;
inline constexpr uint64_t INIT_RESERVED          = 1ULL << 31;
inline constexpr uint64_t SECURITY_CTX           = 1ULL << 32;
inline constexpr uint64_t HAS_INODE_DAX          = 1ULL << 33;
inline constexpr uint64_t CREATE_SUPP_GROUP      = 1ULL << 34;
inline constexpr uint64_t ALLOW_IDMAP            = 1ULL << 35;
inline constexpr uint64_t HAS_EXPIRE_ONLY        = 1ULL << 36;
inline constexpr uint64_t HAS_TMPFILE            = 1ULL << 37;
inline constexpr uint64_t DIRECT_IO_ALLOW_MMAP   = 1ULL << 38;
inline constexpr uint64_t PASSTHROUGH            = 1ULL << 39;
inline constexpr uint64_t NO_EXPORT_SUPPORT      = 1ULL << 40;

// ---------------------------------------------------------------------------
// Release flags
// ---------------------------------------------------------------------------
inline constexpr uint32_t RELEASE_FLUSH        = 1u << 0;
inline constexpr uint32_t RELEASE_FLOCK_UNLOCK = 1u << 1;

// ---------------------------------------------------------------------------
// Getattr flags
// ---------------------------------------------------------------------------
inline constexpr uint32_t GETATTR_FH = 1u << 0;

// ---------------------------------------------------------------------------
// Lock flags
// ---------------------------------------------------------------------------
inline constexpr uint32_t LK_FLOCK = 1u << 0;

// ---------------------------------------------------------------------------
// Write flags
// ---------------------------------------------------------------------------
inline constexpr uint32_t WRITE_CACHE     = 1u << 0;
inline constexpr uint32_t WRITE_LOCKOWNER = 1u << 1;
inline constexpr uint32_t WRITE_KILL_PRIV = 1u << 2;

// ---------------------------------------------------------------------------
// Read flags
// ---------------------------------------------------------------------------
inline constexpr uint32_t READ_LOCKOWNER = 1u << 1;

// ---------------------------------------------------------------------------
// Ioctl flags
// ---------------------------------------------------------------------------
inline constexpr uint32_t IOCTL_COMPAT       = 1u << 0;
inline constexpr uint32_t IOCTL_UNRESTRICTED  = 1u << 1;
inline constexpr uint32_t IOCTL_RETRY        = 1u << 2;
inline constexpr uint32_t IOCTL_32BIT        = 1u << 3;
inline constexpr uint32_t IOCTL_DIR          = 1u << 4;
inline constexpr uint32_t IOCTL_COMPAT_X32   = 1u << 5;
inline constexpr uint32_t IOCTL_MAX_IOV      = 256;

// ---------------------------------------------------------------------------
// Poll flags
// ---------------------------------------------------------------------------
inline constexpr uint32_t POLL_SCHEDULE_NOTIFY = 1u << 0;

// ---------------------------------------------------------------------------
// Fsync flags
// ---------------------------------------------------------------------------
inline constexpr uint32_t FSYNC_FDATASYNC = 1u << 0;

// ---------------------------------------------------------------------------
// Attr flags
// ---------------------------------------------------------------------------
inline constexpr uint32_t ATTR_SUBMOUNT = 1u << 0;
inline constexpr uint32_t ATTR_DAX      = 1u << 1;

// ---------------------------------------------------------------------------
// Open kill suidgid flag
// ---------------------------------------------------------------------------
inline constexpr uint32_t OPEN_KILL_SUIDGID = 1u << 0;

// ---------------------------------------------------------------------------
// Setxattr flags
// ---------------------------------------------------------------------------
inline constexpr uint32_t SETXATTR_ACL_KILL_SGID = 1u << 0;

// ---------------------------------------------------------------------------
// SetupMapping flags
// ---------------------------------------------------------------------------
inline constexpr uint64_t SETUPMAPPING_FLAG_WRITE = 1ULL << 0;
inline constexpr uint64_t SETUPMAPPING_FLAG_READ  = 1ULL << 1;

// ---------------------------------------------------------------------------
// Opcode enum (51 opcodes, gaps at 7 and 19)
// ---------------------------------------------------------------------------
enum class Opcode : uint32_t {
    Lookup          = 1,
    Forget          = 2,
    Getattr         = 3,
    Setattr         = 4,
    Readlink        = 5,
    Symlink         = 6,
    // 7 is unused
    Mknod           = 8,
    Mkdir           = 9,
    Unlink          = 10,
    Rmdir           = 11,
    Rename          = 12,
    Link            = 13,
    Open            = 14,
    Read            = 15,
    Write           = 16,
    Statfs          = 17,
    Release         = 18,
    // 19 is unused
    Fsync           = 20,
    Setxattr        = 21,
    Getxattr        = 22,
    Listxattr       = 23,
    Removexattr     = 24,
    Flush           = 25,
    Init            = 26,
    Opendir         = 27,
    Readdir         = 28,
    Releasedir      = 29,
    Fsyncdir        = 30,
    Getlk           = 31,
    Setlk           = 32,
    Setlkw          = 33,
    Access          = 34,
    Create          = 35,
    Interrupt       = 36,
    Bmap            = 37,
    Destroy         = 38,
    Ioctl           = 39,
    Poll            = 40,
    NotifyReply     = 41,
    BatchForget     = 42,
    Fallocate       = 43,
    Readdirplus     = 44,
    Rename2         = 45,
    Lseek           = 46,
    CopyFileRange   = 47,
    SetupMapping    = 48,
    RemoveMapping   = 49,
    Syncfs          = 50,
    TmpFile         = 51,
};

// ---------------------------------------------------------------------------
// NotifyOpcode enum
// ---------------------------------------------------------------------------
enum class NotifyOpcode : uint32_t {
    Poll            = 1,
    InvalInode      = 2,
    InvalEntry      = 3,
    Store           = 4,
    Retrieve        = 5,
    Delete          = 6,
    CodeMax         = 7,
};

// ---------------------------------------------------------------------------
// ExtType enum (extension header types)
// ---------------------------------------------------------------------------
enum class ExtType : uint32_t {
    SecCtx    = 1,
    SupGroups = 2,
};

inline constexpr uint32_t MAX_NR_SECCTX    = 31;
inline constexpr uint32_t EXT_SUP_GROUPS   = 32;

// ---------------------------------------------------------------------------
// Wire-format structures (all packed, POD, little-endian on wire)
// ---------------------------------------------------------------------------

// Request header (40 bytes)
struct __attribute__((packed)) InHeader {
    uint32_t len;
    uint32_t opcode;
    uint64_t unique;
    uint64_t nodeid;
    uint32_t uid;
    uint32_t gid;
    uint32_t pid;
    uint16_t total_extlen;
    uint16_t padding;
};

// Response header (16 bytes)
struct __attribute__((packed)) OutHeader {
    uint32_t len;
    int32_t  error;
    uint64_t unique;
};

// File attributes (88 bytes)
struct __attribute__((packed)) Attr {
    uint64_t ino;
    uint64_t size;
    uint64_t blocks;
    uint64_t atime;
    uint64_t mtime;
    uint64_t ctime;
    uint32_t atimensec;
    uint32_t mtimensec;
    uint32_t ctimensec;
    uint32_t mode;
    uint32_t nlink;
    uint32_t uid;
    uint32_t gid;
    uint32_t rdev;
    uint32_t blksize;
    uint32_t flags;
};

// Filesystem statistics
struct __attribute__((packed)) Kstatfs {
    uint64_t blocks;
    uint64_t bfree;
    uint64_t bavail;
    uint64_t files;
    uint64_t ffree;
    uint32_t bsize;
    uint32_t namelen;
    uint32_t frsize;
    uint32_t padding;
    uint32_t spare[6];
};

struct __attribute__((packed)) StatfsOut {
    Kstatfs st;
};

// Entry response (128 bytes with Attr)
struct __attribute__((packed)) EntryOut {
    uint64_t nodeid;
    uint64_t generation;
    uint64_t entry_valid;
    uint64_t attr_valid;
    uint32_t entry_valid_nsec;
    uint32_t attr_valid_nsec;
    Attr     attr;
};

// Attribute response
struct __attribute__((packed)) AttrOut {
    uint64_t attr_valid;
    uint32_t attr_valid_nsec;
    uint32_t dummy;
    Attr     attr;
};

// Forget
struct __attribute__((packed)) ForgetIn {
    uint64_t nlookup;
};

struct __attribute__((packed)) ForgetOne {
    uint64_t nodeid;
    uint64_t nlookup;
};

struct __attribute__((packed)) BatchForgetIn {
    uint32_t count;
    uint32_t dummy;
};

// Getattr
struct __attribute__((packed)) GetattrIn {
    uint32_t flags;
    uint32_t dummy;
    uint64_t fh;
};

// Mknod
struct __attribute__((packed)) MknodIn {
    uint32_t mode;
    uint32_t rdev;
    uint32_t umask;
    uint32_t padding;
};

// Mkdir
struct __attribute__((packed)) MkdirIn {
    uint32_t mode;
    uint32_t umask;
};

// Rename (old-style)
struct __attribute__((packed)) RenameIn {
    uint64_t newdir;
};

// Rename2 (with flags)
struct __attribute__((packed)) Rename2In {
    uint64_t newdir;
    uint32_t flags;
    uint32_t padding;
};

// Link
struct __attribute__((packed)) LinkIn {
    uint64_t oldnodeid;
};

// Setattr
struct __attribute__((packed)) SetattrIn {
    uint32_t valid;
    uint32_t padding;
    uint64_t fh;
    uint64_t size;
    uint64_t lock_owner;
    uint64_t atime;
    uint64_t mtime;
    uint64_t ctime;
    uint32_t atimensec;
    uint32_t mtimensec;
    uint32_t ctimensec;
    uint32_t mode;
    uint32_t unused4;
    uint32_t uid;
    uint32_t gid;
    uint32_t unused5;
};

// Open
struct __attribute__((packed)) OpenIn {
    uint32_t flags;
    uint32_t open_flags;
};

// Create
struct __attribute__((packed)) CreateIn {
    uint32_t flags;
    uint32_t mode;
    uint32_t umask;
    uint32_t open_flags;
};

// Open response
struct __attribute__((packed)) OpenOut {
    uint64_t fh;
    uint32_t open_flags;
    int32_t  passthrough;
};

// Release
struct __attribute__((packed)) ReleaseIn {
    uint64_t fh;
    uint32_t flags;
    uint32_t release_flags;
    uint64_t lock_owner;
};

// Flush
struct __attribute__((packed)) FlushIn {
    uint64_t fh;
    uint32_t unused;
    uint32_t padding;
    uint64_t lock_owner;
};

// Read
struct __attribute__((packed)) ReadIn {
    uint64_t fh;
    uint64_t offset;
    uint32_t size;
    uint32_t read_flags;
    uint64_t lock_owner;
    uint32_t flags;
    uint32_t padding;
};

// Write
struct __attribute__((packed)) WriteIn {
    uint64_t fh;
    uint64_t offset;
    uint32_t size;
    uint32_t write_flags;
    uint64_t lock_owner;
    uint32_t flags;
    uint32_t padding;
};

struct __attribute__((packed)) WriteOut {
    uint32_t size;
    uint32_t padding;
};

// Fsync
struct __attribute__((packed)) FsyncIn {
    uint64_t fh;
    uint32_t fsync_flags;
    uint32_t padding;
};

// Setxattr (extended, with setxattr_flags)
struct __attribute__((packed)) SetxattrIn {
    uint32_t size;
    uint32_t flags;
    uint32_t setxattr_flags;
    uint32_t padding;
};

// Setxattr (compat, without setxattr_flags)
struct __attribute__((packed)) SetxattrInCompat {
    uint32_t size;
    uint32_t flags;
};

// Getxattr
struct __attribute__((packed)) GetxattrIn {
    uint32_t size;
    uint32_t padding;
};

struct __attribute__((packed)) GetxattrOut {
    uint32_t size;
    uint32_t padding;
};

// File lock
struct __attribute__((packed)) FileLock {
    uint64_t start;
    uint64_t end;
    uint32_t type_;
    uint32_t pid;
};

// Lock input
struct __attribute__((packed)) LkIn {
    uint64_t fh;
    uint64_t owner;
    FileLock lk;
    uint32_t lk_flags;
    uint32_t padding;
};

// Lock output
struct __attribute__((packed)) LkOut {
    FileLock lk;
};

// Access
struct __attribute__((packed)) AccessIn {
    uint32_t mask;
    uint32_t padding;
};

// Init negotiation (compat — pre-INIT_EXT)
struct __attribute__((packed)) InitInCompat {
    uint32_t major;
    uint32_t minor;
    uint32_t max_readahead;
    uint32_t flags;
};

// Init negotiation (extended portion, follows InitInCompat)
struct __attribute__((packed)) InitInExt {
    uint32_t flags2;
    uint32_t unused[11];
};

// Init response
struct __attribute__((packed)) InitOut {
    uint32_t major;
    uint32_t minor;
    uint32_t max_readahead;
    uint32_t flags;
    uint16_t max_background;
    uint16_t congestion_threshold;
    uint32_t max_write;
    uint32_t time_gran;
    uint16_t max_pages;
    uint16_t map_alignment;
    uint32_t flags2;
    uint32_t unused[7];
};

// Interrupt
struct __attribute__((packed)) InterruptIn {
    uint64_t unique;
};

// Bmap
struct __attribute__((packed)) BmapIn {
    uint64_t block;
    uint32_t blocksize;
    uint32_t padding;
};

struct __attribute__((packed)) BmapOut {
    uint64_t block;
};

// Ioctl
struct __attribute__((packed)) IoctlIn {
    uint64_t fh;
    uint32_t flags;
    uint32_t cmd;
    uint64_t arg;
    uint32_t in_size;
    uint32_t out_size;
};

struct __attribute__((packed)) IoctlIovec {
    uint64_t base;
    uint64_t len;
};

struct __attribute__((packed)) IoctlOut {
    int32_t  result;
    uint32_t flags;
    uint32_t in_iovs;
    uint32_t out_iovs;
};

// Poll
struct __attribute__((packed)) PollIn {
    uint64_t fh;
    uint64_t kh;
    uint32_t flags;
    uint32_t events;
};

struct __attribute__((packed)) PollOut {
    uint32_t revents;
    uint32_t padding;
};

struct __attribute__((packed)) NotifyPollWakeupOut {
    uint64_t kh;
};

// Fallocate
struct __attribute__((packed)) FallocateIn {
    uint64_t fh;
    uint64_t offset;
    uint64_t length;
    uint32_t mode;
    uint32_t padding;
};

// Directory entry (variable-length: name follows immediately)
struct __attribute__((packed)) Dirent {
    uint64_t ino;
    uint64_t off;
    uint32_t namelen;
    uint32_t type_;
    // char name[0];  (name follows, padded to 8-byte boundary)
};

// Readdirplus entry (variable-length: Dirent + name follows)
struct __attribute__((packed)) Direntplus {
    EntryOut entry_out;
    Dirent   dirent;
    // char name[0];
};

// Lseek
struct __attribute__((packed)) LseekIn {
    uint64_t fh;
    uint64_t offset;
    uint32_t whence;
    uint32_t padding;
};

struct __attribute__((packed)) LseekOut {
    uint64_t offset;
};

// Copy file range
struct __attribute__((packed)) CopyfilerangeIn {
    uint64_t fh_in;
    uint64_t off_in;
    uint64_t nodeid_out;
    uint64_t fh_out;
    uint64_t off_out;
    uint64_t len;
    uint64_t flags;
};

// DAX / virtiofs mapping
struct __attribute__((packed)) SetupmappingIn {
    uint64_t fh;
    uint64_t foffset;
    uint64_t len;
    uint64_t flags;
    uint64_t moffset;
};

struct __attribute__((packed)) RemovemappingIn {
    uint32_t count;
};

struct __attribute__((packed)) RemovemappingOne {
    uint64_t moffset;
    uint64_t len;
};

// Syncfs
struct __attribute__((packed)) SyncfsIn {
    uint64_t padding;
};

// ---------------------------------------------------------------------------
// Notification structures (kernel -> userspace notifications)
// ---------------------------------------------------------------------------

struct __attribute__((packed)) NotifyInvalInodeOut {
    uint64_t ino;
    int64_t  off;
    int64_t  len;
};

struct __attribute__((packed)) NotifyInvalEntryOut {
    uint64_t parent;
    uint32_t namelen;
    uint32_t flags;
};

struct __attribute__((packed)) NotifyDeleteOut {
    uint64_t parent;
    uint64_t child;
    uint32_t namelen;
    uint32_t padding;
};

struct __attribute__((packed)) NotifyStoreOut {
    uint64_t nodeid;
    uint64_t offset;
    uint32_t size;
    uint32_t padding;
};

struct __attribute__((packed)) NotifyRetrieveOut {
    uint64_t notify_unique;
    uint64_t nodeid;
    uint64_t offset;
    uint32_t size;
    uint32_t padding;
};

struct __attribute__((packed)) NotifyRetrieveIn {
    uint64_t dummy1;
    uint64_t offset;
    uint32_t size;
    uint32_t dummy2;
    uint64_t dummy3;
    uint64_t dummy4;
};

// ---------------------------------------------------------------------------
// Extension header structures (security context, supplementary groups)
// ---------------------------------------------------------------------------

struct __attribute__((packed)) ExtHeader {
    uint32_t size;
    uint32_t ext_type;
};

struct __attribute__((packed)) Secctx {
    uint32_t size;
    uint32_t padding;
};

struct __attribute__((packed)) SecctxHeader {
    uint32_t size;
    uint32_t nr_secctx;
};

struct __attribute__((packed)) SuppGroups {
    uint32_t nr_groups;
    // uint32_t groups[0];  (array of GIDs follows)
};

// ---------------------------------------------------------------------------
// Dirent size helpers
// ---------------------------------------------------------------------------

// Align value to 8-byte boundary (FUSE requirement for dirent padding).
inline constexpr uint64_t fuse_dirent_align(uint64_t x) {
    return (x + 7) & ~static_cast<uint64_t>(7);
}

inline constexpr uint64_t fuse_dirent_size(uint32_t namelen) {
    return fuse_dirent_align(sizeof(Dirent) + namelen);
}

inline constexpr uint64_t fuse_direntplus_size(uint32_t namelen) {
    return fuse_dirent_align(sizeof(Direntplus) + namelen);
}

// ---------------------------------------------------------------------------
// Debug helper: opcode name for logging
// ---------------------------------------------------------------------------
static inline const char* opcode_name(Opcode op) {
    switch (op) {
    case Opcode::Lookup:        return "LOOKUP";
    case Opcode::Forget:        return "FORGET";
    case Opcode::Getattr:       return "GETATTR";
    case Opcode::Setattr:       return "SETATTR";
    case Opcode::Readlink:      return "READLINK";
    case Opcode::Symlink:       return "SYMLINK";
    case Opcode::Mknod:         return "MKNOD";
    case Opcode::Mkdir:         return "MKDIR";
    case Opcode::Unlink:        return "UNLINK";
    case Opcode::Rmdir:         return "RMDIR";
    case Opcode::Rename:        return "RENAME";
    case Opcode::Link:          return "LINK";
    case Opcode::Open:          return "OPEN";
    case Opcode::Read:          return "READ";
    case Opcode::Write:         return "WRITE";
    case Opcode::Statfs:        return "STATFS";
    case Opcode::Release:       return "RELEASE";
    case Opcode::Fsync:         return "FSYNC";
    case Opcode::Setxattr:      return "SETXATTR";
    case Opcode::Getxattr:      return "GETXATTR";
    case Opcode::Listxattr:     return "LISTXATTR";
    case Opcode::Removexattr:   return "REMOVEXATTR";
    case Opcode::Flush:         return "FLUSH";
    case Opcode::Init:          return "INIT";
    case Opcode::Opendir:       return "OPENDIR";
    case Opcode::Readdir:       return "READDIR";
    case Opcode::Releasedir:    return "RELEASEDIR";
    case Opcode::Fsyncdir:      return "FSYNCDIR";
    case Opcode::Getlk:         return "GETLK";
    case Opcode::Setlk:         return "SETLK";
    case Opcode::Setlkw:        return "SETLKW";
    case Opcode::Access:        return "ACCESS";
    case Opcode::Create:        return "CREATE";
    case Opcode::Interrupt:     return "INTERRUPT";
    case Opcode::Bmap:          return "BMAP";
    case Opcode::Destroy:       return "DESTROY";
    case Opcode::Ioctl:         return "IOCTL";
    case Opcode::Poll:          return "POLL";
    case Opcode::NotifyReply:   return "NOTIFY_REPLY";
    case Opcode::BatchForget:   return "BATCH_FORGET";
    case Opcode::Fallocate:     return "FALLOCATE";
    case Opcode::Readdirplus:   return "READDIRPLUS";
    case Opcode::Rename2:       return "RENAME2";
    case Opcode::Lseek:         return "LSEEK";
    case Opcode::CopyFileRange: return "COPY_FILE_RANGE";
    case Opcode::SetupMapping:  return "SETUPMAPPING";
    case Opcode::RemoveMapping: return "REMOVEMAPPING";
    case Opcode::Syncfs:        return "SYNCFS";
    case Opcode::TmpFile:       return "TMPFILE";
    default:                    return "UNKNOWN";
    }
}

// Debug helper: notification opcode name
static inline const char* notify_opcode_name(NotifyOpcode op) {
    switch (op) {
    case NotifyOpcode::Poll:       return "NOTIFY_POLL";
    case NotifyOpcode::InvalInode: return "NOTIFY_INVAL_INODE";
    case NotifyOpcode::InvalEntry: return "NOTIFY_INVAL_ENTRY";
    case NotifyOpcode::Store:      return "NOTIFY_STORE";
    case NotifyOpcode::Retrieve:   return "NOTIFY_RETRIEVE";
    case NotifyOpcode::Delete:     return "NOTIFY_DELETE";
    default:                       return "NOTIFY_UNKNOWN";
    }
}

}  // namespace virtiofsd::fuse
