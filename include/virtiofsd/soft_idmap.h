#pragma once

#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace virtiofsd {

// Error thrown when a mapping explicitly forbids an ID
class MapError : public std::runtime_error {
public:
    explicit MapError(const std::string& msg) : std::runtime_error(msg) {}
};

// Command-line ID mapping specification
// Format: "type:inside_id:outside_id:count" where type is one of:
// guest, host, squash-guest, squash-host, bidirectional, forbid-guest
struct IdMapSpec {
    enum class Type {
        Guest,          // Map guest range to host range 1:1
        Host,           // Map host range to guest range 1:1
        SquashGuest,    // Map all guest IDs in range to single host ID
        SquashHost,     // Map all host IDs in range to single guest ID
        Bidirectional,  // 1:1 mapping in both directions
        ForbidGuest,    // Forbid guest IDs in range (return error)
    };

    Type type;
    uint32_t inside_id;   // Start of range in "inside" domain
    uint32_t outside_id;  // Start of range in "outside" domain
    uint32_t count;       // Number of IDs in range

    // Parse from string like "guest:1000:2000:100"
    static IdMapSpec parse(const std::string& s);
    std::string to_string() const;
};

// A single mapping entry
struct MapEntry {
    enum class Kind {
        Range,   // 1:1 mapping with offset
        Squash,  // Many-to-one mapping
        Fail,    // Explicitly forbidden
    };

    Kind kind;
    uint32_t start;    // Start of range in source domain
    uint32_t count;    // Number of IDs
    uint32_t target;   // Target ID (for Range: start of target range; for Squash: single target)
};

// Bidirectional ID map: maps guest IDs to host IDs and vice versa
// Template parameters are just tags for type safety
template <typename GuestTag, typename HostTag>
class SoftIdMap {
public:
    SoftIdMap() = default;

    // Build from command-line specs
    static SoftIdMap from_specs(const std::vector<IdMapSpec>& specs);

    // Map guest ID to host ID. Returns nullopt if no mapping, throws MapError if forbidden
    std::optional<uint32_t> to_host(uint32_t guest_id) const;

    // Map host ID to guest ID. Returns nullopt if no mapping
    std::optional<uint32_t> to_guest(uint32_t host_id) const;

    bool empty() const { return guest_to_host_.empty() && host_to_guest_.empty(); }

private:
    std::vector<MapEntry> guest_to_host_;
    std::vector<MapEntry> host_to_guest_;

    static std::optional<uint32_t> lookup(const std::vector<MapEntry>& entries, uint32_t id);
};

// Convenience type aliases
struct GuestUidTag {};
struct HostUidTag {};
struct GuestGidTag {};
struct HostGidTag {};

using SoftUidMap = SoftIdMap<GuestUidTag, HostUidTag>;
using SoftGidMap = SoftIdMap<GuestGidTag, HostGidTag>;

} // namespace virtiofsd
