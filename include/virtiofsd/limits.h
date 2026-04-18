#pragma once

#include <cstdint>
#include <optional>
#include <string>

namespace virtiofsd {

constexpr uint64_t DEFAULT_NOFILE = 1000000;

// Setup RLIMIT_NOFILE. Returns the actual soft limit set.
// Reads /proc/sys/fs/nr_open for maximum.
// target defaults to DEFAULT_NOFILE.
uint64_t setup_rlimit_nofile(std::optional<uint64_t> target = std::nullopt);

}  // namespace virtiofsd
