#pragma once

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <queue>
#include <string>
#include <thread>
#include <vector>

namespace virtiofsd {

class Server;

// Guest memory region mapped into our address space
struct MemoryRegion {
    uint64_t guest_phys_addr;
    uint64_t memory_size;
    uint64_t userspace_addr;
    uint64_t mmap_offset;
    void* mmap_addr = nullptr;
    size_t mmap_len = 0;
};

// Virtio queue (vring)
struct VirtQueue {
    uint16_t size = 0;
    bool enabled = false;
    bool started = false;
    int call_fd = -1;
    int kick_fd = -1;
    uint64_t desc_table = 0;
    uint64_t avail_ring = 0;
    uint64_t used_ring = 0;
    uint16_t last_avail_idx = 0;
    uint16_t last_used_idx = 0;
    bool event_idx = false;
};

// Virtio descriptor
struct VirtioDescriptor {
    uint64_t addr;
    uint32_t len;
    uint16_t flags;
    uint16_t next;
};

// Vring structures matching virtio spec layout
struct __attribute__((packed)) VringDesc {
    uint64_t addr;
    uint32_t len;
    uint16_t flags;
    uint16_t next;
};

struct __attribute__((packed)) VringAvail {
    uint16_t flags;
    uint16_t idx;

    const uint16_t* ring_ptr() const {
        return reinterpret_cast<const uint16_t*>(
            reinterpret_cast<const char*>(this) + sizeof(*this));
    }
};

struct __attribute__((packed)) VringUsedElem {
    uint32_t id;
    uint32_t len;
};

struct __attribute__((packed)) VringUsed {
    uint16_t flags;
    uint16_t idx;

    VringUsedElem* ring_ptr() {
        return reinterpret_cast<VringUsedElem*>(
            reinterpret_cast<char*>(this) + sizeof(*this));
    }
    const VringUsedElem* ring_ptr() const {
        return reinterpret_cast<const VringUsedElem*>(
            reinterpret_cast<const char*>(this) + sizeof(*this));
    }
};

// Descriptor flags
constexpr uint16_t VRING_DESC_F_NEXT = 1;
constexpr uint16_t VRING_DESC_F_WRITE = 2;
constexpr uint16_t VRING_DESC_F_INDIRECT = 4;

// Virtio feature bits
constexpr int VIRTIO_F_VERSION_1 = 32;
constexpr int VIRTIO_F_RING_PACKED = 34;
constexpr int VHOST_USER_F_PROTOCOL_FEATURES = 30;

// Vhost-user protocol feature bits
constexpr uint64_t VHOST_USER_PROTOCOL_F_MQ = 0;
constexpr uint64_t VHOST_USER_PROTOCOL_F_LOG_SHMFD = 1;
constexpr uint64_t VHOST_USER_PROTOCOL_F_RARP = 2;
constexpr uint64_t VHOST_USER_PROTOCOL_F_REPLY_ACK = 3;
constexpr uint64_t VHOST_USER_PROTOCOL_F_NET_MTU = 4;
constexpr uint64_t VHOST_USER_PROTOCOL_F_BACKEND_REQ = 5;
constexpr uint64_t VHOST_USER_PROTOCOL_F_CROSS_ENDIAN = 6;
constexpr uint64_t VHOST_USER_PROTOCOL_F_CRYPTO_SESSION = 7;
constexpr uint64_t VHOST_USER_PROTOCOL_F_PAGEFAULT = 8;
constexpr uint64_t VHOST_USER_PROTOCOL_F_CONFIG = 9;
constexpr uint64_t VHOST_USER_PROTOCOL_F_BACKEND_SEND_FD = 10;
constexpr uint64_t VHOST_USER_PROTOCOL_F_HOST_NOTIFIER = 11;
constexpr uint64_t VHOST_USER_PROTOCOL_F_INFLIGHT_SHMFD = 12;
constexpr uint64_t VHOST_USER_PROTOCOL_F_RESET_DEVICE = 13;
constexpr uint64_t VHOST_USER_PROTOCOL_F_INBAND_NOTIFICATIONS = 14;
constexpr uint64_t VHOST_USER_PROTOCOL_F_CONFIGURE_MEM_SLOTS = 15;
constexpr uint64_t VHOST_USER_PROTOCOL_F_STATUS = 16;
constexpr uint64_t VHOST_USER_PROTOCOL_F_XEN_MMAP = 17;
constexpr uint64_t VHOST_USER_PROTOCOL_F_SHARED_OBJECT = 18;
constexpr uint64_t VHOST_USER_PROTOCOL_F_DEVICE_STATE = 19;
constexpr uint64_t VHOST_USER_PROTOCOL_F_LOG_ALL = 20;

// Vhost-user message types
enum class VhostUserMsgType : uint32_t {
    NONE = 0,
    GET_FEATURES = 1,
    SET_FEATURES = 2,
    SET_OWNER = 3,
    RESET_OWNER = 4,
    SET_MEM_TABLE = 5,
    SET_LOG_BASE = 6,
    SET_LOG_FD = 7,
    SET_VRING_NUM = 8,
    SET_VRING_ADDR = 9,
    SET_VRING_BASE = 10,
    GET_VRING_BASE = 11,
    SET_VRING_KICK = 12,
    SET_VRING_CALL = 13,
    SET_VRING_ERR = 14,
    GET_PROTOCOL_FEATURES = 15,
    SET_PROTOCOL_FEATURES = 16,
    GET_QUEUE_NUM = 17,
    SET_VRING_ENABLE = 18,
    SEND_RARP = 19,
    NET_SET_MTU = 20,
    SET_BACKEND_REQ_FD = 21,
    IOTLB_MSG = 22,
    SET_VRING_ENDIAN = 23,
    GET_CONFIG = 24,
    SET_CONFIG = 25,
    CREATE_CRYPTO_SESSION = 26,
    CLOSE_CRYPTO_SESSION = 27,
    POSTCOPY_ADVISE = 28,
    POSTCOPY_LISTEN = 29,
    POSTCOPY_END = 30,
    GET_INFLIGHT_FD = 31,
    SET_INFLIGHT_FD = 32,
    GPU_SET_SOCKET = 33,
    RESET_DEVICE = 34,
    VRING_KICK = 35,
    GET_MAX_MEM_SLOTS = 36,
    ADD_MEM_REG = 37,
    REM_MEM_REG = 38,
    SET_STATUS = 39,
    GET_STATUS = 40,
    GET_SHARED_OBJECT = 41,
    SET_DEVICE_STATE_FD = 42,
    CHECK_DEVICE_STATE = 43,
};

// Vhost-user message header
struct __attribute__((packed)) VhostUserMsgHeader {
    uint32_t request;
    uint32_t flags;
    uint32_t size;
};

constexpr uint32_t VHOST_USER_VERSION = 1;
constexpr uint32_t VHOST_USER_REPLY_MASK = 1 << 2;
constexpr uint32_t VHOST_USER_NEED_REPLY_MASK = 1 << 3;
constexpr int VHOST_USER_MAX_FDS = 8;

// VirtioFsConfig - the virtio-fs device config space
struct __attribute__((packed)) VirtioFsConfig {
    char tag[36];
    uint32_t num_request_queues;
};

// Create and bind a listening Unix socket. Returns the fd.
// Call this before sandbox/seccomp, then pass fd to VhostUserBackend::set_listen_fd().
int create_listen_socket(const std::string& socket_path);

// Main vhost-user backend class
class VhostUserBackend {
public:
    VhostUserBackend(const std::string& tag,
                     std::shared_ptr<Server> server,
                     const std::string& socket_path,
                     size_t thread_pool_size = 0);
    ~VhostUserBackend();

    VhostUserBackend(const VhostUserBackend&) = delete;
    VhostUserBackend& operator=(const VhostUserBackend&) = delete;

    void setup_socket();  // Call before seccomp; creates, binds, listens
    void set_listen_fd(int fd);  // Use a pre-created listening socket fd
    void run();           // Call after seccomp; accepts and runs event loop
    void stop();

private:
    // Vhost-user message handling
    void handle_message();
    void handle_get_features();
    void handle_set_features();
    void handle_set_owner();
    void handle_set_mem_table();
    void handle_set_vring_num();
    void handle_set_vring_addr();
    void handle_set_vring_base();
    void handle_get_vring_base();
    void handle_set_vring_kick();
    void handle_set_vring_call();
    void handle_set_vring_err();
    void handle_set_vring_enable();
    void handle_get_protocol_features();
    void handle_set_protocol_features();
    void handle_get_queue_num();
    void handle_get_config();
    void handle_add_mem_reg();
    void handle_rem_mem_reg();
    void handle_get_max_mem_slots();
    void handle_reset_device();

    // Virtqueue processing
    void process_queue(int queue_idx);
    void process_descriptor_chain(int queue_idx, uint16_t desc_idx);

    // Guest memory access
    void* translate_addr(uint64_t guest_addr, size_t len) const;

    // Socket I/O
    void recv_msg(VhostUserMsgHeader& hdr, std::vector<uint8_t>& payload,
                  std::vector<int>& fds);
    void send_reply(const VhostUserMsgHeader& req_hdr,
                    const void* payload, size_t payload_size);

    // Notify guest via eventfd
    void signal_used(int queue_idx);

    // Update used ring
    void add_used(int queue_idx, uint16_t desc_idx, uint32_t len);

    // Unmap all memory regions
    void unmap_mem_regions();

    // Close a file descriptor if valid, then set to -1
    static void close_fd(int& fd);

    // Thread pool work dispatch
    void dispatch_work(std::function<void()> work);
    void worker_thread_func();

    std::string tag_;
    std::shared_ptr<Server> server_;
    std::string socket_path_;
    size_t thread_pool_size_;

    int listen_fd_ = -1;
    int conn_fd_ = -1;
    std::atomic<bool> running_{false};

    // Memory regions from QEMU
    std::vector<MemoryRegion> mem_regions_;
    mutable std::mutex mem_mutex_;

    // Virtqueues (hiprio + request queues)
    static constexpr int MAX_QUEUES = 4;
    VirtQueue queues_[MAX_QUEUES];
    std::mutex queue_mutexes_[MAX_QUEUES];

    // Negotiated features
    uint64_t features_ = 0;
    uint64_t protocol_features_ = 0;
    bool acked_features_ = false;

    // Config
    VirtioFsConfig config_{};

    // Stored message for current processing
    VhostUserMsgHeader cur_hdr_{};
    std::vector<uint8_t> cur_payload_;
    std::vector<int> cur_fds_;

    // Worker thread pool
    std::vector<std::thread> workers_;
    std::queue<std::function<void()>> work_queue_;
    std::mutex work_mutex_;
    std::condition_variable work_cv_;
    std::atomic<bool> pool_shutdown_{false};

    // Epoll fd for event loop
    int epoll_fd_ = -1;
};

}  // namespace virtiofsd
