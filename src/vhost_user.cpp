#include "virtiofsd/vhost_user.h"
#include "virtiofsd/descriptor_utils.h"
#include "virtiofsd/fuse_server.h"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <deque>
#include <stdexcept>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

namespace virtiofsd {

namespace {

constexpr size_t VHOST_USER_HDR_SIZE = sizeof(VhostUserMsgHeader);
constexpr size_t VHOST_USER_MAX_PAYLOAD = 4096;
constexpr size_t MAX_MEM_SLOTS = 509;

// Supported virtio features
uint64_t supported_virtio_features() {
    return (1ULL << VIRTIO_F_VERSION_1) |
           (1ULL << VHOST_USER_F_PROTOCOL_FEATURES);
}

// Supported vhost-user protocol features
uint64_t supported_protocol_features() {
    return (1ULL << VHOST_USER_PROTOCOL_F_MQ) |
           (1ULL << VHOST_USER_PROTOCOL_F_REPLY_ACK) |
           (1ULL << VHOST_USER_PROTOCOL_F_CONFIG) |
           (1ULL << VHOST_USER_PROTOCOL_F_CONFIGURE_MEM_SLOTS) |
           (1ULL << VHOST_USER_PROTOCOL_F_RESET_DEVICE);
}

const char* msg_type_str(uint32_t type) {
    switch (static_cast<VhostUserMsgType>(type)) {
    case VhostUserMsgType::GET_FEATURES: return "GET_FEATURES";
    case VhostUserMsgType::SET_FEATURES: return "SET_FEATURES";
    case VhostUserMsgType::SET_OWNER: return "SET_OWNER";
    case VhostUserMsgType::RESET_OWNER: return "RESET_OWNER";
    case VhostUserMsgType::SET_MEM_TABLE: return "SET_MEM_TABLE";
    case VhostUserMsgType::SET_VRING_NUM: return "SET_VRING_NUM";
    case VhostUserMsgType::SET_VRING_ADDR: return "SET_VRING_ADDR";
    case VhostUserMsgType::SET_VRING_BASE: return "SET_VRING_BASE";
    case VhostUserMsgType::GET_VRING_BASE: return "GET_VRING_BASE";
    case VhostUserMsgType::SET_VRING_KICK: return "SET_VRING_KICK";
    case VhostUserMsgType::SET_VRING_CALL: return "SET_VRING_CALL";
    case VhostUserMsgType::SET_VRING_ERR: return "SET_VRING_ERR";
    case VhostUserMsgType::SET_VRING_ENABLE: return "SET_VRING_ENABLE";
    case VhostUserMsgType::GET_PROTOCOL_FEATURES: return "GET_PROTOCOL_FEATURES";
    case VhostUserMsgType::SET_PROTOCOL_FEATURES: return "SET_PROTOCOL_FEATURES";
    case VhostUserMsgType::GET_QUEUE_NUM: return "GET_QUEUE_NUM";
    case VhostUserMsgType::GET_CONFIG: return "GET_CONFIG";
    case VhostUserMsgType::ADD_MEM_REG: return "ADD_MEM_REG";
    case VhostUserMsgType::REM_MEM_REG: return "REM_MEM_REG";
    case VhostUserMsgType::GET_MAX_MEM_SLOTS: return "GET_MAX_MEM_SLOTS";
    case VhostUserMsgType::RESET_DEVICE: return "RESET_DEVICE";
    default: return "UNKNOWN";
    }
}

}  // namespace

// ---------------------------------------------------------------------------
// Construction / Destruction
// ---------------------------------------------------------------------------

VhostUserBackend::VhostUserBackend(const std::string& tag,
                                   std::shared_ptr<Server> server,
                                   const std::string& socket_path,
                                   size_t thread_pool_size)
    : tag_(tag),
      server_(std::move(server)),
      socket_path_(socket_path),
      thread_pool_size_(thread_pool_size) {
    std::memset(&config_, 0, sizeof(config_));
    size_t tag_len = std::min(tag_.size(), sizeof(config_.tag) - 1);
    std::memcpy(config_.tag, tag_.c_str(), tag_len);
    // num_request_queues = MAX_QUEUES - 1 (queue 0 is hiprio)
    config_.num_request_queues = MAX_QUEUES - 1;
}

VhostUserBackend::~VhostUserBackend() {
    stop();

    // If run() was called, workers are already joined there.
    // If run() was NOT called (early error path), shut down the pool here.
    if (!pool_shutdown_) {
        {
            std::lock_guard<std::mutex> lk(work_mutex_);
            pool_shutdown_ = true;
            std::queue<std::function<void()>> empty;
            work_queue_.swap(empty);
        }
        work_cv_.notify_all();
    }
    for (auto& w : workers_) {
        if (w.joinable()) w.join();
    }

    // Close fds
    for (int i = 0; i < MAX_QUEUES; ++i) {
        close_fd(queues_[i].kick_fd);
        close_fd(queues_[i].call_fd);
    }
    close_fd(conn_fd_);
    close_fd(listen_fd_);
    close_fd(epoll_fd_);

    unmap_mem_regions();

    // Clean up socket file
    if (!socket_path_.empty()) {
        ::unlink(socket_path_.c_str());
    }
}

void VhostUserBackend::close_fd(int& fd) {
    if (fd >= 0) {
        ::close(fd);
        fd = -1;
    }
}

// ---------------------------------------------------------------------------
// Thread pool
// ---------------------------------------------------------------------------

void VhostUserBackend::worker_thread_func() {
    while (true) {
        std::function<void()> task;
        {
            std::unique_lock<std::mutex> lk(work_mutex_);
            work_cv_.wait(lk, [this] {
                return pool_shutdown_.load() || !work_queue_.empty();
            });
            if (pool_shutdown_ && work_queue_.empty()) return;
            task = std::move(work_queue_.front());
            work_queue_.pop();
        }
        task();
    }
}

void VhostUserBackend::dispatch_work(std::function<void()> work) {
    if (thread_pool_size_ == 0) {
        work();
        return;
    }
    {
        std::lock_guard<std::mutex> lk(work_mutex_);
        work_queue_.push(std::move(work));
    }
    work_cv_.notify_one();
}

// ---------------------------------------------------------------------------
// Socket setup and main loop
// ---------------------------------------------------------------------------

int create_listen_socket(const std::string& socket_path) {
    // Remove stale socket
    ::unlink(socket_path.c_str());

    int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        throw std::runtime_error("socket() failed: " +
                                 std::string(std::strerror(errno)));
    }

    struct sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (socket_path.size() >= sizeof(addr.sun_path)) {
        ::close(fd);
        throw std::runtime_error("socket path too long");
    }
    std::strncpy(addr.sun_path, socket_path.c_str(), sizeof(addr.sun_path) - 1);

    if (::bind(fd, reinterpret_cast<struct sockaddr*>(&addr),
               sizeof(addr)) < 0) {
        int e = errno;
        ::close(fd);
        throw std::runtime_error("bind() failed: " +
                                 std::string(std::strerror(e)));
    }

    if (::listen(fd, 1) < 0) {
        int e = errno;
        ::close(fd);
        throw std::runtime_error("listen() failed: " +
                                 std::string(std::strerror(e)));
    }

    fprintf(stderr, "vhost-user: listening on %s\n", socket_path.c_str());
    return fd;
}

void VhostUserBackend::set_listen_fd(int fd) {
    listen_fd_ = fd;
}

void VhostUserBackend::setup_socket() {
    // Remove stale socket
    ::unlink(socket_path_.c_str());

    // Create listening socket
    listen_fd_ = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (listen_fd_ < 0) {
        throw std::runtime_error("socket() failed: " +
                                 std::string(std::strerror(errno)));
    }

    struct sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (socket_path_.size() >= sizeof(addr.sun_path)) {
        throw std::runtime_error("socket path too long");
    }
    std::strncpy(addr.sun_path, socket_path_.c_str(), sizeof(addr.sun_path) - 1);

    if (::bind(listen_fd_, reinterpret_cast<struct sockaddr*>(&addr),
               sizeof(addr)) < 0) {
        throw std::runtime_error("bind() failed: " +
                                 std::string(std::strerror(errno)));
    }

    if (::listen(listen_fd_, 1) < 0) {
        throw std::runtime_error("listen() failed: " +
                                 std::string(std::strerror(errno)));
    }

    fprintf(stderr, "vhost-user: listening on %s\n", socket_path_.c_str());
}

void VhostUserBackend::run() {
    // If setup_socket() wasn't called explicitly, do it now
    if (listen_fd_ < 0) {
        setup_socket();
    }

    // Accept connection from QEMU
    conn_fd_ = ::accept4(listen_fd_, nullptr, nullptr, SOCK_CLOEXEC);
    if (conn_fd_ < 0) {
        throw std::runtime_error("accept() failed: " +
                                 std::string(std::strerror(errno)));
    }

    fprintf(stderr, "vhost-user: connected\n");

    // Start thread pool
    for (size_t i = 0; i < thread_pool_size_; ++i) {
        workers_.emplace_back(&VhostUserBackend::worker_thread_func, this);
    }

    // Create epoll instance
    epoll_fd_ = ::epoll_create1(0);
    if (epoll_fd_ < 0) {
        throw std::runtime_error("epoll_create1() failed: " +
                                 std::string(std::strerror(errno)));
    }

    // Add connection fd to epoll
    struct epoll_event ev{};
    ev.events = EPOLLIN;
    ev.data.fd = conn_fd_;
    if (::epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, conn_fd_, &ev) < 0) {
        throw std::runtime_error("epoll_ctl(conn_fd) failed: " +
                                 std::string(std::strerror(errno)));
    }

    running_ = true;

    constexpr int MAX_EVENTS = 16;
    struct epoll_event events[MAX_EVENTS];

    while (running_) {
        int nfds = ::epoll_wait(epoll_fd_, events, MAX_EVENTS, 500);
        if (nfds < 0) {
            if (errno == EINTR) continue;
            throw std::runtime_error("epoll_wait() failed: " +
                                     std::string(std::strerror(errno)));
        }

        for (int i = 0; i < nfds; ++i) {
            int fd = events[i].data.fd;

            if (fd == conn_fd_) {
                // Vhost-user protocol message from QEMU
                try {
                    handle_message();
                } catch (const std::exception& e) {
                    fprintf(stderr, "vhost-user: connection error: %s\n",
                            e.what());
                    running_ = false;
                    break;
                }
            } else {
                // Kick fd - find which queue this belongs to
                for (int q = 0; q < MAX_QUEUES; ++q) {
                    if (fd == queues_[q].kick_fd) {
                        // Drain the eventfd
                        uint64_t val;
                        if (::read(fd, &val, sizeof(val)) < 0 &&
                            errno != EAGAIN) {
                            fprintf(stderr,
                                    "vhost-user: kick read error queue %d\n",
                                    q);
                        }
                        // Queue 0 (hiprio) always runs in main thread
                        if (q == 0 || thread_pool_size_ == 0) {
                            process_queue(q);
                        } else {
                            int queue_idx = q;
                            dispatch_work([this, queue_idx] {
                                process_queue(queue_idx);
                            });
                        }
                        break;
                    }
                }
            }
        }
    }

    // Graceful shutdown: stop all queues, remove kick fds from epoll,
    // and drain/join the worker pool BEFORE returning.  This ensures no
    // worker is touching shared memory when the destructor runs.
    for (int i = 0; i < MAX_QUEUES; ++i) {
        auto& vq = queues_[i];
        vq.started = false;
        if (vq.kick_fd >= 0 && epoll_fd_ >= 0) {
            ::epoll_ctl(epoll_fd_, EPOLL_CTL_DEL, vq.kick_fd, nullptr);
        }
    }

    {
        std::lock_guard<std::mutex> lk(work_mutex_);
        pool_shutdown_ = true;
        std::queue<std::function<void()>> empty;
        work_queue_.swap(empty);
    }
    work_cv_.notify_all();
    for (auto& w : workers_) {
        if (w.joinable()) w.join();
    }
    workers_.clear();
}

void VhostUserBackend::stop() {
    running_ = false;
}

// ---------------------------------------------------------------------------
// Socket I/O with SCM_RIGHTS
// ---------------------------------------------------------------------------

void VhostUserBackend::recv_msg(VhostUserMsgHeader& hdr,
                                std::vector<uint8_t>& payload,
                                std::vector<int>& fds) {
    // Buffer for header + max payload
    std::vector<uint8_t> buf(VHOST_USER_HDR_SIZE + VHOST_USER_MAX_PAYLOAD);

    // Ancillary data buffer for SCM_RIGHTS
    union {
        char buf[CMSG_SPACE(VHOST_USER_MAX_FDS * sizeof(int))];
        struct cmsghdr align;
    } cmsg_buf{};

    struct iovec iov{};
    iov.iov_base = buf.data();
    iov.iov_len = VHOST_USER_HDR_SIZE;

    struct msghdr msg{};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.buf;
    msg.msg_controllen = sizeof(cmsg_buf.buf);

    // Receive header first
    ssize_t rc = ::recvmsg(conn_fd_, &msg, MSG_CMSG_CLOEXEC);
    if (rc <= 0) {
        if (rc == 0) {
            throw std::runtime_error("connection closed");
        }
        throw std::runtime_error("recvmsg() failed: " +
                                 std::string(std::strerror(errno)));
    }

    std::memcpy(&hdr, buf.data(), VHOST_USER_HDR_SIZE);

    if ((hdr.flags & 0x3) != VHOST_USER_VERSION) {
        throw std::runtime_error("invalid vhost-user version");
    }

    // Extract file descriptors from ancillary data
    fds.clear();
    for (struct cmsghdr* cmsg = CMSG_FIRSTHDR(&msg); cmsg != nullptr;
         cmsg = CMSG_NXTHDR(&msg, cmsg)) {
        if (cmsg->cmsg_level == SOL_SOCKET &&
            cmsg->cmsg_type == SCM_RIGHTS) {
            int nfds = (cmsg->cmsg_len - CMSG_LEN(0)) / sizeof(int);
            int* fd_ptr = reinterpret_cast<int*>(CMSG_DATA(cmsg));
            for (int i = 0; i < nfds; ++i) {
                fds.push_back(fd_ptr[i]);
            }
        }
    }

    // Read payload if any
    payload.clear();
    if (hdr.size > 0) {
        if (hdr.size > VHOST_USER_MAX_PAYLOAD) {
            throw std::runtime_error("payload too large");
        }
        payload.resize(hdr.size);
        size_t received = 0;
        while (received < hdr.size) {
            ssize_t n = ::read(conn_fd_, payload.data() + received,
                               hdr.size - received);
            if (n <= 0) {
                if (n < 0 && errno == EINTR) continue;
                throw std::runtime_error("failed to read payload");
            }
            received += static_cast<size_t>(n);
        }
    }
}

void VhostUserBackend::send_reply(const VhostUserMsgHeader& req_hdr,
                                  const void* payload, size_t payload_size) {
    VhostUserMsgHeader reply{};
    reply.request = req_hdr.request;
    reply.flags = VHOST_USER_VERSION | VHOST_USER_REPLY_MASK;
    reply.size = static_cast<uint32_t>(payload_size);

    struct iovec iov[2];
    int iovcnt = 1;
    iov[0].iov_base = &reply;
    iov[0].iov_len = VHOST_USER_HDR_SIZE;

    if (payload && payload_size > 0) {
        iov[1].iov_base = const_cast<void*>(payload);
        iov[1].iov_len = payload_size;
        iovcnt = 2;
    }

    struct msghdr msg{};
    msg.msg_iov = iov;
    msg.msg_iovlen = iovcnt;

    ssize_t rc = ::sendmsg(conn_fd_, &msg, MSG_NOSIGNAL);
    if (rc < 0) {
        throw std::runtime_error("sendmsg() failed: " +
                                 std::string(std::strerror(errno)));
    }
}

// ---------------------------------------------------------------------------
// Message dispatch
// ---------------------------------------------------------------------------

void VhostUserBackend::handle_message() {
    recv_msg(cur_hdr_, cur_payload_, cur_fds_);

    auto type = static_cast<VhostUserMsgType>(cur_hdr_.request);
    fprintf(stderr, "vhost-user: received %s (%u)\n",
            msg_type_str(cur_hdr_.request), cur_hdr_.request);

    switch (type) {
    case VhostUserMsgType::GET_FEATURES:
        handle_get_features();
        break;
    case VhostUserMsgType::SET_FEATURES:
        handle_set_features();
        break;
    case VhostUserMsgType::SET_OWNER:
        handle_set_owner();
        break;
    case VhostUserMsgType::RESET_OWNER:
        // No-op — we don't track ownership state
        break;
    case VhostUserMsgType::SET_MEM_TABLE:
        handle_set_mem_table();
        break;
    case VhostUserMsgType::SET_VRING_NUM:
        handle_set_vring_num();
        break;
    case VhostUserMsgType::SET_VRING_ADDR:
        handle_set_vring_addr();
        break;
    case VhostUserMsgType::SET_VRING_BASE:
        handle_set_vring_base();
        break;
    case VhostUserMsgType::GET_VRING_BASE:
        handle_get_vring_base();
        break;
    case VhostUserMsgType::SET_VRING_KICK:
        handle_set_vring_kick();
        break;
    case VhostUserMsgType::SET_VRING_CALL:
        handle_set_vring_call();
        break;
    case VhostUserMsgType::SET_VRING_ERR:
        handle_set_vring_err();
        break;
    case VhostUserMsgType::SET_VRING_ENABLE:
        handle_set_vring_enable();
        break;
    case VhostUserMsgType::GET_PROTOCOL_FEATURES:
        handle_get_protocol_features();
        break;
    case VhostUserMsgType::SET_PROTOCOL_FEATURES:
        handle_set_protocol_features();
        break;
    case VhostUserMsgType::GET_QUEUE_NUM:
        handle_get_queue_num();
        break;
    case VhostUserMsgType::GET_CONFIG:
        handle_get_config();
        break;
    case VhostUserMsgType::ADD_MEM_REG:
        handle_add_mem_reg();
        break;
    case VhostUserMsgType::REM_MEM_REG:
        handle_rem_mem_reg();
        break;
    case VhostUserMsgType::GET_MAX_MEM_SLOTS:
        handle_get_max_mem_slots();
        break;
    case VhostUserMsgType::RESET_DEVICE:
        handle_reset_device();
        break;
    default:
        fprintf(stderr, "vhost-user: unhandled message type %u\n",
                cur_hdr_.request);
        break;
    }

    // Send REPLY_ACK for any SET message that requests one, unless the handler
    // already sent a reply (GET handlers always reply with data).
    // QEMU's process_message_reply expects payload.u64 == 0 for success.
    if ((cur_hdr_.flags & VHOST_USER_NEED_REPLY_MASK) &&
        !(cur_hdr_.flags & VHOST_USER_REPLY_MASK)) {
        // Only reply if the handler didn't already send one
        // GET messages already send replies; SET messages generally don't
        auto t = static_cast<VhostUserMsgType>(cur_hdr_.request);
        bool is_get = (t == VhostUserMsgType::GET_FEATURES ||
                       t == VhostUserMsgType::GET_PROTOCOL_FEATURES ||
                       t == VhostUserMsgType::GET_QUEUE_NUM ||
                       t == VhostUserMsgType::GET_CONFIG ||
                       t == VhostUserMsgType::GET_VRING_BASE ||
                       t == VhostUserMsgType::GET_MAX_MEM_SLOTS);
        bool already_replied = (t == VhostUserMsgType::ADD_MEM_REG ||
                                t == VhostUserMsgType::REM_MEM_REG);
        if (!is_get && !already_replied) {
            uint64_t result = 0;
            send_reply(cur_hdr_, &result, sizeof(result));
        }
    }

    // Close any unconsumed fds
    for (int fd : cur_fds_) {
        ::close(fd);
    }
    cur_fds_.clear();
}

// ---------------------------------------------------------------------------
// Feature negotiation
// ---------------------------------------------------------------------------

void VhostUserBackend::handle_get_features() {
    uint64_t features = supported_virtio_features();
    send_reply(cur_hdr_, &features, sizeof(features));
}

void VhostUserBackend::handle_set_features() {
    if (cur_payload_.size() < sizeof(uint64_t)) {
        throw std::runtime_error("SET_FEATURES: payload too small");
    }
    std::memcpy(&features_, cur_payload_.data(), sizeof(features_));
    acked_features_ = true;

    fprintf(stderr, "vhost-user: negotiated features: 0x%lx\n",
            static_cast<unsigned long>(features_));
}

void VhostUserBackend::handle_set_owner() {
    // Nothing to do
}

void VhostUserBackend::handle_get_protocol_features() {
    uint64_t features = supported_protocol_features();
    send_reply(cur_hdr_, &features, sizeof(features));
}

void VhostUserBackend::handle_set_protocol_features() {
    if (cur_payload_.size() < sizeof(uint64_t)) {
        throw std::runtime_error("SET_PROTOCOL_FEATURES: payload too small");
    }
    std::memcpy(&protocol_features_, cur_payload_.data(),
                sizeof(protocol_features_));

    fprintf(stderr, "vhost-user: negotiated protocol features: 0x%lx\n",
            static_cast<unsigned long>(protocol_features_));
}

void VhostUserBackend::handle_get_queue_num() {
    uint64_t num = MAX_QUEUES;
    send_reply(cur_hdr_, &num, sizeof(num));
}

void VhostUserBackend::handle_get_config() {
    // The payload contains: offset(4) + size(4) + flags(4) + padding
    // We reply with the full config
    send_reply(cur_hdr_, &config_, sizeof(config_));
}

void VhostUserBackend::handle_get_max_mem_slots() {
    uint64_t slots = MAX_MEM_SLOTS;
    send_reply(cur_hdr_, &slots, sizeof(slots));
}

// ---------------------------------------------------------------------------
// Memory region management
// ---------------------------------------------------------------------------

void VhostUserBackend::unmap_mem_regions() {
    std::lock_guard<std::mutex> lk(mem_mutex_);
    for (auto& region : mem_regions_) {
        if (region.mmap_addr && region.mmap_addr != MAP_FAILED) {
            // mmap_addr has mmap_offset added; undo to get original base
            void* base = static_cast<uint8_t*>(region.mmap_addr) -
                         region.mmap_offset;
            ::munmap(base, region.mmap_len);
            region.mmap_addr = nullptr;
        }
    }
    mem_regions_.clear();
}

void VhostUserBackend::handle_set_mem_table() {
    // Payload layout:
    //   uint32_t num_regions
    //   uint32_t padding
    //   struct { uint64_t guest_phys_addr, memory_size, userspace_addr, mmap_offset } regions[num]
    // File descriptors received via SCM_RIGHTS

    if (cur_payload_.size() < 8) {
        throw std::runtime_error("SET_MEM_TABLE: payload too small");
    }

    uint32_t num_regions;
    std::memcpy(&num_regions, cur_payload_.data(), sizeof(num_regions));

    constexpr size_t region_entry_size = 4 * sizeof(uint64_t);
    size_t expected = 8 + num_regions * region_entry_size;
    if (cur_payload_.size() < expected) {
        throw std::runtime_error("SET_MEM_TABLE: payload too small for regions");
    }

    if (cur_fds_.size() < num_regions) {
        throw std::runtime_error("SET_MEM_TABLE: not enough fds");
    }

    // Unmap old regions
    unmap_mem_regions();

    std::lock_guard<std::mutex> lk(mem_mutex_);
    const uint8_t* p = cur_payload_.data() + 8;
    for (uint32_t i = 0; i < num_regions; ++i) {
        MemoryRegion region{};
        std::memcpy(&region.guest_phys_addr, p + 0, 8);
        std::memcpy(&region.memory_size, p + 8, 8);
        std::memcpy(&region.userspace_addr, p + 16, 8);
        std::memcpy(&region.mmap_offset, p + 24, 8);
        p += region_entry_size;

        region.mmap_len = region.memory_size + region.mmap_offset;
        region.mmap_addr = ::mmap(nullptr, region.mmap_len,
                                  PROT_READ | PROT_WRITE, MAP_SHARED,
                                  cur_fds_[i], 0);
        if (region.mmap_addr == MAP_FAILED) {
            throw std::runtime_error("mmap() failed for memory region: " +
                                     std::string(std::strerror(errno)));
        }

        // Adjust for mmap_offset: the usable region starts at mmap_addr + mmap_offset
        region.mmap_addr = static_cast<uint8_t*>(region.mmap_addr) +
                           region.mmap_offset;

        // Close the fd - we have our mapping now
        ::close(cur_fds_[i]);
        mem_regions_.push_back(region);
    }

    // Mark consumed fds so destructor won't double-close
    cur_fds_.erase(cur_fds_.begin(),
                   cur_fds_.begin() + static_cast<ptrdiff_t>(num_regions));

    fprintf(stderr, "vhost-user: mapped %u memory regions\n", num_regions);
}

void VhostUserBackend::handle_add_mem_reg() {
    // Single region add (CONFIGURE_MEM_SLOTS protocol)
    // Payload: struct { uint64_t guest_phys_addr, memory_size, userspace_addr, mmap_offset } + padding
    constexpr size_t region_entry_size = 4 * sizeof(uint64_t);
    // Payload may have padding; we only need the first 32 bytes
    if (cur_payload_.size() < region_entry_size) {
        throw std::runtime_error("ADD_MEM_REG: payload too small");
    }
    if (cur_fds_.empty()) {
        throw std::runtime_error("ADD_MEM_REG: no fd received");
    }

    MemoryRegion region{};
    const uint8_t* p = cur_payload_.data();
    // Skip 8 bytes padding that QEMU sends before the region descriptor
    if (cur_payload_.size() >= 8 + region_entry_size) {
        p += 8;
    }
    std::memcpy(&region.guest_phys_addr, p + 0, 8);
    std::memcpy(&region.memory_size, p + 8, 8);
    std::memcpy(&region.userspace_addr, p + 16, 8);
    std::memcpy(&region.mmap_offset, p + 24, 8);

    region.mmap_len = region.memory_size + region.mmap_offset;
    region.mmap_addr = ::mmap(nullptr, region.mmap_len,
                              PROT_READ | PROT_WRITE, MAP_SHARED,
                              cur_fds_[0], 0);
    if (region.mmap_addr == MAP_FAILED) {
        throw std::runtime_error("ADD_MEM_REG mmap() failed: " +
                                 std::string(std::strerror(errno)));
    }

    region.mmap_addr = static_cast<uint8_t*>(region.mmap_addr) +
                       region.mmap_offset;

    ::close(cur_fds_[0]);
    cur_fds_.erase(cur_fds_.begin());

    {
        std::lock_guard<std::mutex> lk(mem_mutex_);
        mem_regions_.push_back(region);
    }

    fprintf(stderr, "vhost-user: added memory region (addr=0x%lx, size=0x%lx)\n",
            static_cast<unsigned long>(region.guest_phys_addr),
            static_cast<unsigned long>(region.memory_size));

    // Send reply if requested (payload u64=0 means success)
    if (cur_hdr_.flags & VHOST_USER_NEED_REPLY_MASK) {
        uint64_t result = 0;
        send_reply(cur_hdr_, &result, sizeof(result));
    }
}

void VhostUserBackend::handle_rem_mem_reg() {
    // Remove a memory region by matching userspace_addr and memory_size
    constexpr size_t region_entry_size = 4 * sizeof(uint64_t);
    if (cur_payload_.size() < region_entry_size) {
        throw std::runtime_error("REM_MEM_REG: payload too small");
    }

    const uint8_t* p = cur_payload_.data();
    if (cur_payload_.size() >= 8 + region_entry_size) {
        p += 8;
    }

    uint64_t guest_phys_addr, memory_size, userspace_addr;
    std::memcpy(&guest_phys_addr, p + 0, 8);
    std::memcpy(&memory_size, p + 8, 8);
    std::memcpy(&userspace_addr, p + 16, 8);

    std::lock_guard<std::mutex> lk(mem_mutex_);
    auto it = std::find_if(mem_regions_.begin(), mem_regions_.end(),
                           [&](const MemoryRegion& r) {
                               return r.userspace_addr == userspace_addr &&
                                      r.memory_size == memory_size;
                           });

    if (it != mem_regions_.end()) {
        if (it->mmap_addr) {
            // Undo the mmap_offset adjustment before unmapping
            void* base = static_cast<uint8_t*>(it->mmap_addr) - it->mmap_offset;
            ::munmap(base, it->mmap_len);
        }
        mem_regions_.erase(it);
        fprintf(stderr, "vhost-user: removed memory region (addr=0x%lx)\n",
                static_cast<unsigned long>(userspace_addr));
    }

    if (cur_hdr_.flags & VHOST_USER_NEED_REPLY_MASK) {
        uint64_t result = 0;
        send_reply(cur_hdr_, &result, sizeof(result));
    }
}

// ---------------------------------------------------------------------------
// Virtqueue configuration
// ---------------------------------------------------------------------------

void VhostUserBackend::handle_set_vring_num() {
    // Payload: struct { uint32_t index; uint32_t num; }
    if (cur_payload_.size() < 8) {
        throw std::runtime_error("SET_VRING_NUM: payload too small");
    }
    uint32_t index, num;
    std::memcpy(&index, cur_payload_.data(), 4);
    std::memcpy(&num, cur_payload_.data() + 4, 4);

    if (index >= MAX_QUEUES) {
        throw std::runtime_error("SET_VRING_NUM: queue index out of range");
    }
    queues_[index].size = static_cast<uint16_t>(num);
    fprintf(stderr, "vhost-user: queue %u size = %u\n", index, num);
}

void VhostUserBackend::handle_set_vring_addr() {
    // Payload: struct { uint32_t index, flags; uint64_t desc, used, avail, log; }
    if (cur_payload_.size() < 40) {
        throw std::runtime_error("SET_VRING_ADDR: payload too small");
    }

    uint32_t index;
    std::memcpy(&index, cur_payload_.data(), 4);
    if (index >= MAX_QUEUES) {
        throw std::runtime_error("SET_VRING_ADDR: queue index out of range");
    }

    auto& vq = queues_[index];
    std::memcpy(&vq.desc_table, cur_payload_.data() + 8, 8);
    std::memcpy(&vq.used_ring, cur_payload_.data() + 16, 8);
    std::memcpy(&vq.avail_ring, cur_payload_.data() + 24, 8);
    // log_guest_addr at offset 32 - ignored

    fprintf(stderr, "vhost-user: queue %u addr desc=0x%lx avail=0x%lx used=0x%lx\n",
            index,
            static_cast<unsigned long>(vq.desc_table),
            static_cast<unsigned long>(vq.avail_ring),
            static_cast<unsigned long>(vq.used_ring));
}

void VhostUserBackend::handle_set_vring_base() {
    // Payload: struct { uint32_t index; uint32_t num; }
    if (cur_payload_.size() < 8) {
        throw std::runtime_error("SET_VRING_BASE: payload too small");
    }
    uint32_t index, base;
    std::memcpy(&index, cur_payload_.data(), 4);
    std::memcpy(&base, cur_payload_.data() + 4, 4);

    if (index >= MAX_QUEUES) {
        throw std::runtime_error("SET_VRING_BASE: queue index out of range");
    }
    queues_[index].last_avail_idx = static_cast<uint16_t>(base);
    queues_[index].last_used_idx = static_cast<uint16_t>(base);
}

void VhostUserBackend::handle_get_vring_base() {
    // Payload: struct { uint32_t index; uint32_t padding; }
    if (cur_payload_.size() < 4) {
        throw std::runtime_error("GET_VRING_BASE: payload too small");
    }
    uint32_t index;
    std::memcpy(&index, cur_payload_.data(), 4);

    if (index >= MAX_QUEUES) {
        throw std::runtime_error("GET_VRING_BASE: queue index out of range");
    }

    auto& vq = queues_[index];

    // Remove kick fd from epoll before stopping queue
    if (vq.kick_fd >= 0 && epoll_fd_ >= 0) {
        ::epoll_ctl(epoll_fd_, EPOLL_CTL_DEL, vq.kick_fd, nullptr);
    }

    // Stop the queue
    vq.started = false;
    vq.enabled = false;

    struct {
        uint32_t index;
        uint32_t num;
    } reply{};
    reply.index = index;
    reply.num = vq.last_avail_idx;

    send_reply(cur_hdr_, &reply, sizeof(reply));

    // Reset queue state
    close_fd(vq.kick_fd);
    close_fd(vq.call_fd);
    vq.size = 0;
    vq.desc_table = 0;
    vq.avail_ring = 0;
    vq.used_ring = 0;
}

void VhostUserBackend::handle_set_vring_kick() {
    // Payload: uint64_t with index in low 8 bits, NOFDS flag in bit 8
    if (cur_payload_.size() < 8) {
        throw std::runtime_error("SET_VRING_KICK: payload too small");
    }
    uint64_t val;
    std::memcpy(&val, cur_payload_.data(), 8);

    uint32_t index = val & 0xFF;
    bool nofds = (val >> 8) & 1;

    if (index >= MAX_QUEUES) {
        throw std::runtime_error("SET_VRING_KICK: queue index out of range");
    }

    auto& vq = queues_[index];

    // Close old kick fd
    if (vq.kick_fd >= 0 && epoll_fd_ >= 0) {
        ::epoll_ctl(epoll_fd_, EPOLL_CTL_DEL, vq.kick_fd, nullptr);
    }
    close_fd(vq.kick_fd);

    if (!nofds && !cur_fds_.empty()) {
        vq.kick_fd = cur_fds_[0];
        cur_fds_.erase(cur_fds_.begin());

        // Add kick fd to epoll
        if (epoll_fd_ >= 0) {
            struct epoll_event ev{};
            ev.events = EPOLLIN;
            ev.data.fd = vq.kick_fd;
            if (::epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, vq.kick_fd, &ev) < 0) {
                throw std::runtime_error("epoll_ctl(kick_fd) failed: " +
                                         std::string(std::strerror(errno)));
            }
        }

        vq.started = true;
        fprintf(stderr, "vhost-user: queue %u kick fd = %d (started)\n",
                index, vq.kick_fd);
    }
}

void VhostUserBackend::handle_set_vring_call() {
    if (cur_payload_.size() < 8) {
        throw std::runtime_error("SET_VRING_CALL: payload too small");
    }
    uint64_t val;
    std::memcpy(&val, cur_payload_.data(), 8);

    uint32_t index = val & 0xFF;
    bool nofds = (val >> 8) & 1;

    if (index >= MAX_QUEUES) {
        throw std::runtime_error("SET_VRING_CALL: queue index out of range");
    }

    close_fd(queues_[index].call_fd);

    if (!nofds && !cur_fds_.empty()) {
        queues_[index].call_fd = cur_fds_[0];
        cur_fds_.erase(cur_fds_.begin());
        fprintf(stderr, "vhost-user: queue %u call fd = %d\n",
                index, queues_[index].call_fd);
    }
}

void VhostUserBackend::handle_set_vring_err() {
    // We receive an error eventfd but don't use it for virtiofs
    if (cur_payload_.size() < 8) return;

    uint64_t val;
    std::memcpy(&val, cur_payload_.data(), 8);
    bool nofds = (val >> 8) & 1;

    // Close the fd if received - we don't use it
    if (!nofds && !cur_fds_.empty()) {
        ::close(cur_fds_[0]);
        cur_fds_.erase(cur_fds_.begin());
    }
}

void VhostUserBackend::handle_set_vring_enable() {
    if (cur_payload_.size() < 8) {
        throw std::runtime_error("SET_VRING_ENABLE: payload too small");
    }
    uint32_t index, enable;
    std::memcpy(&index, cur_payload_.data(), 4);
    std::memcpy(&enable, cur_payload_.data() + 4, 4);

    if (index >= MAX_QUEUES) {
        throw std::runtime_error("SET_VRING_ENABLE: queue index out of range");
    }
    queues_[index].enabled = (enable != 0);
    fprintf(stderr, "vhost-user: queue %u enabled = %u\n", index, enable);
}

void VhostUserBackend::handle_reset_device() {
    fprintf(stderr, "vhost-user: reset device\n");

    // Stop all queues
    for (int i = 0; i < MAX_QUEUES; ++i) {
        auto& vq = queues_[i];
        if (vq.kick_fd >= 0 && epoll_fd_ >= 0) {
            ::epoll_ctl(epoll_fd_, EPOLL_CTL_DEL, vq.kick_fd, nullptr);
        }
        close_fd(vq.kick_fd);
        close_fd(vq.call_fd);
        vq = VirtQueue{};
    }

    features_ = 0;
    protocol_features_ = 0;
    acked_features_ = false;

    // Notify FUSE server of reset
    server_->destroy();

    if (cur_hdr_.flags & VHOST_USER_NEED_REPLY_MASK) {
        uint64_t result = 0;
        send_reply(cur_hdr_, &result, sizeof(result));
    }
}

// ---------------------------------------------------------------------------
// Guest memory translation
// ---------------------------------------------------------------------------

void* VhostUserBackend::translate_addr(uint64_t guest_addr, size_t len) const {
    std::lock_guard<std::mutex> lk(mem_mutex_);
    // Try matching as guest physical address first (descriptor buffer addresses)
    for (const auto& region : mem_regions_) {
        if (guest_addr >= region.guest_phys_addr &&
            guest_addr + len <= region.guest_phys_addr + region.memory_size) {
            uint64_t offset = guest_addr - region.guest_phys_addr;
            return static_cast<uint8_t*>(region.mmap_addr) + offset;
        }
    }
    // Fall back to userspace address matching (vring metadata addresses)
    for (const auto& region : mem_regions_) {
        if (guest_addr >= region.userspace_addr &&
            guest_addr + len <= region.userspace_addr + region.memory_size) {
            uint64_t offset = guest_addr - region.userspace_addr;
            return static_cast<uint8_t*>(region.mmap_addr) + offset;
        }
    }
    throw std::runtime_error("guest address translation failed: addr=0x" +
                             std::to_string(guest_addr));
}

// ---------------------------------------------------------------------------
// Virtqueue processing
// ---------------------------------------------------------------------------

void VhostUserBackend::process_queue(int queue_idx) {
    if (queue_idx < 0 || queue_idx >= MAX_QUEUES) return;
    if (!running_) return;

    auto& vq = queues_[queue_idx];
    if (!vq.started || vq.size == 0) return;

    // Skip if no memory regions mapped yet (QEMU may kick before memory setup)
    {
        std::lock_guard<std::mutex> lk(mem_mutex_);
        if (mem_regions_.empty()) return;
    }

    try {
        auto* avail = static_cast<VringAvail*>(
            translate_addr(vq.avail_ring,
                           sizeof(VringAvail) + vq.size * sizeof(uint16_t)));

        // Use atomic load for the avail index (guest may update concurrently)
        uint16_t avail_idx = __atomic_load_n(&avail->idx, __ATOMIC_ACQUIRE);

        while (vq.last_avail_idx != avail_idx) {
            if (!running_) break;
            uint16_t desc_idx = avail->ring_ptr()[vq.last_avail_idx % vq.size];
            vq.last_avail_idx++;

            process_descriptor_chain(queue_idx, desc_idx);
        }
    } catch (const std::exception& e) {
        // Suppress errors during shutdown (shared memory may be invalid)
        if (running_) {
            fprintf(stderr, "vhost-user: process_queue error: %s\n", e.what());
        }
    }
}

void VhostUserBackend::process_descriptor_chain(int queue_idx,
                                                uint16_t head_idx) {
    try {
        auto& vq = queues_[queue_idx];

        auto* desc_table = static_cast<VringDesc*>(
            translate_addr(vq.desc_table, vq.size * sizeof(VringDesc)));

        std::deque<VolatileSlice> readable;
        std::deque<VolatileSlice> writable;

        uint16_t idx = head_idx;
        uint32_t chain_len = 0;
        constexpr uint32_t MAX_CHAIN_LEN = 1024;

    while (true) {
        if (idx >= vq.size) {
            throw std::runtime_error("descriptor index out of range");
        }
        if (++chain_len > MAX_CHAIN_LEN) {
            throw std::runtime_error("descriptor chain too long");
        }

        auto& desc = desc_table[idx];

        // Handle indirect descriptors
        if (desc.flags & VRING_DESC_F_INDIRECT) {
            uint32_t indirect_count = desc.len / sizeof(VringDesc);
            auto* indirect_table = static_cast<VringDesc*>(
                translate_addr(desc.addr, desc.len));

            uint16_t iidx = 0;
            for (uint32_t i = 0; i < indirect_count; ++i) {
                auto& idesc = indirect_table[iidx];
                uint32_t ilen = idesc.len;
                void* addr = translate_addr(idesc.addr, ilen);

                if (idesc.flags & VRING_DESC_F_WRITE) {
                    writable.emplace_back(static_cast<uint8_t*>(addr), ilen);
                } else {
                    readable.emplace_back(static_cast<uint8_t*>(addr), ilen);
                }

                if (!(idesc.flags & VRING_DESC_F_NEXT)) break;
                iidx = idesc.next;
            }
        } else {
            uint32_t dlen = desc.len;
            void* addr = translate_addr(desc.addr, dlen);

            if (desc.flags & VRING_DESC_F_WRITE) {
                writable.emplace_back(static_cast<uint8_t*>(addr), dlen);
            } else {
                readable.emplace_back(static_cast<uint8_t*>(addr), dlen);
            }
        }

        if (!(desc.flags & VRING_DESC_F_NEXT)) break;
        idx = desc.next;
    }

    Reader reader(std::move(readable));
    Writer writer(std::move(writable));

    size_t msg_len = 0;
    try {
        msg_len = server_->handle_message(reader, writer);
    } catch (const std::exception& e) {
        fprintf(stderr, "vhost-user: FUSE handle error: %s\n", e.what());
        msg_len = writer.bytes_written();
    }

    uint32_t written = static_cast<uint32_t>(msg_len);

    {
        std::lock_guard<std::mutex> lk(queue_mutexes_[queue_idx]);
        add_used(queue_idx, head_idx, written);
    }
    signal_used(queue_idx);

    } catch (const std::exception& e) {
        if (running_) {
            fprintf(stderr, "vhost-user: descriptor chain error: %s\n",
                    e.what());
        }
    }
}

void VhostUserBackend::add_used(int queue_idx, uint16_t desc_idx,
                                uint32_t len) {
    auto& vq = queues_[queue_idx];
    if (!vq.started && !running_) return;

    void* used_ptr = nullptr;
    try {
        used_ptr = translate_addr(
            vq.used_ring,
            sizeof(VringUsed) + vq.size * sizeof(VringUsedElem));
    } catch (...) {
        return;
    }

    auto* used = static_cast<VringUsed*>(used_ptr);

    uint16_t used_idx = vq.last_used_idx % vq.size;
    used->ring_ptr()[used_idx].id = desc_idx;
    used->ring_ptr()[used_idx].len = len;

    // Memory barrier before updating the used index
    __atomic_thread_fence(__ATOMIC_RELEASE);

    vq.last_used_idx++;
    __atomic_store_n(&used->idx, vq.last_used_idx, __ATOMIC_RELEASE);
}

void VhostUserBackend::signal_used(int queue_idx) {
    auto& vq = queues_[queue_idx];
    if (vq.call_fd < 0) return;

    uint64_t val = 1;
    ssize_t rc = ::write(vq.call_fd, &val, sizeof(val));
    if (rc < 0 && errno != EAGAIN) {
        fprintf(stderr, "vhost-user: signal_used write error queue %d: %s\n",
                queue_idx, std::strerror(errno));
    }
}

}  // namespace virtiofsd
