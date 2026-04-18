// SPDX-License-Identifier: Apache-2.0

#include "virtiofsd/migration.h"

#include <cerrno>
#include <cstring>
#include <system_error>

namespace virtiofsd {

// --- BinaryWriter ---

void BinaryWriter::write_u8(uint8_t v) {
    data_.push_back(v);
}

void BinaryWriter::write_u32(uint32_t v) {
    size_t pos = data_.size();
    data_.resize(pos + sizeof(v));
    std::memcpy(data_.data() + pos, &v, sizeof(v));
}

void BinaryWriter::write_u64(uint64_t v) {
    size_t pos = data_.size();
    data_.resize(pos + sizeof(v));
    std::memcpy(data_.data() + pos, &v, sizeof(v));
}

void BinaryWriter::write_i32(int32_t v) {
    uint32_t u;
    std::memcpy(&u, &v, sizeof(u));
    write_u32(u);
}

void BinaryWriter::write_i64(int64_t v) {
    uint64_t u;
    std::memcpy(&u, &v, sizeof(u));
    write_u64(u);
}

void BinaryWriter::write_string(const std::string& s) {
    write_u32(static_cast<uint32_t>(s.size()));
    data_.insert(data_.end(), s.begin(), s.end());
}

void BinaryWriter::write_bytes(const std::vector<uint8_t>& b) {
    write_u32(static_cast<uint32_t>(b.size()));
    data_.insert(data_.end(), b.begin(), b.end());
}

// --- BinaryReader ---

BinaryReader::BinaryReader(const std::vector<uint8_t>& data) : data_(data) {}

void BinaryReader::check_remaining(size_t n) const {
    if (pos_ + n > data_.size()) {
        throw std::system_error(EINVAL, std::generic_category(),
                                "migration: truncated data");
    }
}

uint8_t BinaryReader::read_u8() {
    check_remaining(1);
    return data_[pos_++];
}

uint32_t BinaryReader::read_u32() {
    check_remaining(sizeof(uint32_t));
    uint32_t v;
    std::memcpy(&v, data_.data() + pos_, sizeof(v));
    pos_ += sizeof(v);
    return v;
}

uint64_t BinaryReader::read_u64() {
    check_remaining(sizeof(uint64_t));
    uint64_t v;
    std::memcpy(&v, data_.data() + pos_, sizeof(v));
    pos_ += sizeof(v);
    return v;
}

int32_t BinaryReader::read_i32() {
    uint32_t u = read_u32();
    int32_t v;
    std::memcpy(&v, &u, sizeof(v));
    return v;
}

int64_t BinaryReader::read_i64() {
    uint64_t u = read_u64();
    int64_t v;
    std::memcpy(&v, &u, sizeof(v));
    return v;
}

std::string BinaryReader::read_string() {
    uint32_t len = read_u32();
    check_remaining(len);
    std::string s(reinterpret_cast<const char*>(data_.data() + pos_), len);
    pos_ += len;
    return s;
}

std::vector<uint8_t> BinaryReader::read_bytes() {
    uint32_t len = read_u32();
    check_remaining(len);
    std::vector<uint8_t> b(data_.begin() + pos_,
                           data_.begin() + pos_ + len);
    pos_ += len;
    return b;
}

// --- Serialize / Deserialize ---

static void write_inode(BinaryWriter& w, const MigrationInodeState& inode) {
    w.write_u64(inode.inode_id);
    w.write_u64(inode.refcount);
    w.write_u64(inode.ino);
    w.write_u64(inode.dev);
    w.write_i64(inode.mnt_id);
    w.write_u32(inode.mode);
    w.write_bytes(inode.file_handle);
    w.write_i32(inode.file_handle_type);
    w.write_string(inode.relative_path);
}

static void write_handle(BinaryWriter& w, const MigrationHandleState& h) {
    w.write_u64(h.handle_id);
    w.write_u64(h.inode);
    w.write_i32(h.open_flags);
    w.write_string(h.relative_path);
}

static MigrationInodeState read_inode(BinaryReader& r) {
    MigrationInodeState s;
    s.inode_id = r.read_u64();
    s.refcount = r.read_u64();
    s.ino = r.read_u64();
    s.dev = r.read_u64();
    s.mnt_id = r.read_i64();
    s.mode = r.read_u32();
    s.file_handle = r.read_bytes();
    s.file_handle_type = r.read_i32();
    s.relative_path = r.read_string();
    return s;
}

static MigrationHandleState read_handle(BinaryReader& r) {
    MigrationHandleState h;
    h.handle_id = r.read_u64();
    h.inode = r.read_u64();
    h.open_flags = r.read_i32();
    h.relative_path = r.read_string();
    return h;
}

std::vector<uint8_t> serialize_device_state(const DeviceState& state) {
    BinaryWriter w;
    w.write_u32(state.magic);
    w.write_u32(state.version);

    w.write_u32(static_cast<uint32_t>(state.inodes.size()));
    for (const auto& inode : state.inodes) {
        write_inode(w, inode);
    }

    w.write_u32(static_cast<uint32_t>(state.handles.size()));
    for (const auto& handle : state.handles) {
        write_handle(w, handle);
    }

    return w.finish();
}

DeviceState deserialize_device_state(const std::vector<uint8_t>& data) {
    BinaryReader r(data);
    DeviceState state;

    state.magic = r.read_u32();
    if (state.magic != DeviceState::MAGIC) {
        throw std::system_error(EINVAL, std::generic_category(),
                                "migration: bad magic");
    }

    state.version = r.read_u32();
    if (state.version != DeviceState::VERSION) {
        throw std::system_error(EINVAL, std::generic_category(),
                                "migration: unsupported version");
    }

    uint32_t inode_count = r.read_u32();
    state.inodes.reserve(inode_count);
    for (uint32_t i = 0; i < inode_count; ++i) {
        state.inodes.push_back(read_inode(r));
    }

    uint32_t handle_count = r.read_u32();
    state.handles.reserve(handle_count);
    for (uint32_t i = 0; i < handle_count; ++i) {
        state.handles.push_back(read_handle(r));
    }

    return state;
}

} // namespace virtiofsd
