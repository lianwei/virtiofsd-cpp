// SPDX-License-Identifier: Apache-2.0
// Device state serialization for live migration.

#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace virtiofsd {

struct MigrationHandleState {
    uint64_t handle_id;
    uint64_t inode;
    int open_flags;
    std::string relative_path;
};

struct MigrationInodeState {
    uint64_t inode_id;
    uint64_t refcount;
    uint64_t ino;
    uint64_t dev;
    int64_t mnt_id;
    uint32_t mode;
    std::vector<uint8_t> file_handle;
    int file_handle_type;
    std::string relative_path;
};

struct DeviceState {
    static constexpr uint32_t MAGIC = 0x56465344;   // "VFSD"
    static constexpr uint32_t VERSION = 1;

    uint32_t magic = MAGIC;
    uint32_t version = VERSION;
    std::vector<MigrationInodeState> inodes;
    std::vector<MigrationHandleState> handles;
};

std::vector<uint8_t> serialize_device_state(const DeviceState& state);
DeviceState deserialize_device_state(const std::vector<uint8_t>& data);

class BinaryWriter {
public:
    void write_u8(uint8_t v);
    void write_u32(uint32_t v);
    void write_u64(uint64_t v);
    void write_i32(int32_t v);
    void write_i64(int64_t v);
    void write_string(const std::string& s);
    void write_bytes(const std::vector<uint8_t>& b);

    std::vector<uint8_t> finish() { return std::move(data_); }

private:
    std::vector<uint8_t> data_;
};

class BinaryReader {
public:
    explicit BinaryReader(const std::vector<uint8_t>& data);

    uint8_t read_u8();
    uint32_t read_u32();
    uint64_t read_u64();
    int32_t read_i32();
    int64_t read_i64();
    std::string read_string();
    std::vector<uint8_t> read_bytes();

    bool at_end() const { return pos_ >= data_.size(); }

private:
    const std::vector<uint8_t>& data_;
    size_t pos_ = 0;

    void check_remaining(size_t n) const;
};

} // namespace virtiofsd
