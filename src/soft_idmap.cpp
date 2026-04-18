#include "virtiofsd/soft_idmap.h"

#include <charconv>
#include <limits>
#include <sstream>
#include <stdexcept>

namespace virtiofsd {

namespace {

// Split a string by a delimiter, returning exactly the expected number of parts
std::vector<std::string> split(const std::string& s, char delim, size_t expected) {
    std::vector<std::string> parts;
    std::istringstream stream(s);
    std::string part;
    while (std::getline(stream, part, delim)) {
        parts.push_back(std::move(part));
    }
    if (parts.size() != expected) {
        throw std::invalid_argument(
            "Expected " + std::to_string(expected) + " colon-separated fields, got " +
            std::to_string(parts.size()) + " in \"" + s + "\"");
    }
    return parts;
}

uint32_t parse_u32(const std::string& s, const std::string& field_name) {
    uint32_t value = 0;
    auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), value);
    if (ec != std::errc{} || ptr != s.data() + s.size()) {
        throw std::invalid_argument("Invalid " + field_name + ": \"" + s + "\"");
    }
    return value;
}

} // namespace

IdMapSpec IdMapSpec::parse(const std::string& s) {
    auto parts = split(s, ':', 4);

    IdMapSpec spec{};

    const auto& type_str = parts[0];
    if (type_str == "guest") {
        spec.type = Type::Guest;
    } else if (type_str == "host") {
        spec.type = Type::Host;
    } else if (type_str == "squash-guest") {
        spec.type = Type::SquashGuest;
    } else if (type_str == "squash-host") {
        spec.type = Type::SquashHost;
    } else if (type_str == "bidirectional") {
        spec.type = Type::Bidirectional;
    } else if (type_str == "forbid-guest") {
        spec.type = Type::ForbidGuest;
    } else {
        throw std::invalid_argument("Unknown mapping type: \"" + type_str + "\"");
    }

    spec.inside_id = parse_u32(parts[1], "inside_id");
    spec.outside_id = parse_u32(parts[2], "outside_id");
    spec.count = parse_u32(parts[3], "count");

    if (spec.count == 0) {
        throw std::invalid_argument("Count must be greater than 0");
    }

    // Check for overflow: inside_id + count and outside_id + count must not exceed UINT32_MAX
    if (spec.inside_id > std::numeric_limits<uint32_t>::max() - spec.count + 1) {
        throw std::invalid_argument(
            "Overflow: inside_id (" + std::to_string(spec.inside_id) +
            ") + count (" + std::to_string(spec.count) + ") exceeds UINT32_MAX");
    }
    // forbid-guest doesn't use outside_id for range arithmetic, but still validate
    if (spec.type != Type::ForbidGuest &&
        spec.outside_id > std::numeric_limits<uint32_t>::max() - spec.count + 1) {
        throw std::invalid_argument(
            "Overflow: outside_id (" + std::to_string(spec.outside_id) +
            ") + count (" + std::to_string(spec.count) + ") exceeds UINT32_MAX");
    }

    return spec;
}

std::string IdMapSpec::to_string() const {
    std::string type_str;
    switch (type) {
        case Type::Guest:        type_str = "guest"; break;
        case Type::Host:         type_str = "host"; break;
        case Type::SquashGuest:  type_str = "squash-guest"; break;
        case Type::SquashHost:   type_str = "squash-host"; break;
        case Type::Bidirectional: type_str = "bidirectional"; break;
        case Type::ForbidGuest:  type_str = "forbid-guest"; break;
    }
    return type_str + ":" + std::to_string(inside_id) + ":" +
           std::to_string(outside_id) + ":" + std::to_string(count);
}

template <typename GuestTag, typename HostTag>
SoftIdMap<GuestTag, HostTag>
SoftIdMap<GuestTag, HostTag>::from_specs(const std::vector<IdMapSpec>& specs) {
    SoftIdMap map;

    for (const auto& spec : specs) {
        switch (spec.type) {
            case IdMapSpec::Type::Guest:
                // Guest range -> host range (1:1)
                map.guest_to_host_.push_back({
                    MapEntry::Kind::Range, spec.inside_id, spec.count, spec.outside_id});
                // Reverse: host range -> guest range
                map.host_to_guest_.push_back({
                    MapEntry::Kind::Range, spec.outside_id, spec.count, spec.inside_id});
                break;

            case IdMapSpec::Type::Host:
                // Host range -> guest range (1:1)
                map.host_to_guest_.push_back({
                    MapEntry::Kind::Range, spec.inside_id, spec.count, spec.outside_id});
                // Reverse: guest range -> host range
                map.guest_to_host_.push_back({
                    MapEntry::Kind::Range, spec.outside_id, spec.count, spec.inside_id});
                break;

            case IdMapSpec::Type::SquashGuest:
                // All guest IDs in range -> single host ID (no reverse since many-to-one)
                map.guest_to_host_.push_back({
                    MapEntry::Kind::Squash, spec.inside_id, spec.count, spec.outside_id});
                break;

            case IdMapSpec::Type::SquashHost:
                // All host IDs in range -> single guest ID (no reverse)
                map.host_to_guest_.push_back({
                    MapEntry::Kind::Squash, spec.inside_id, spec.count, spec.outside_id});
                break;

            case IdMapSpec::Type::Bidirectional:
                // 1:1 mapping in both directions
                map.guest_to_host_.push_back({
                    MapEntry::Kind::Range, spec.inside_id, spec.count, spec.outside_id});
                map.host_to_guest_.push_back({
                    MapEntry::Kind::Range, spec.outside_id, spec.count, spec.inside_id});
                break;

            case IdMapSpec::Type::ForbidGuest:
                // Forbid guest IDs in range
                map.guest_to_host_.push_back({
                    MapEntry::Kind::Fail, spec.inside_id, spec.count, 0});
                break;
        }
    }

    return map;
}

template <typename GuestTag, typename HostTag>
std::optional<uint32_t>
SoftIdMap<GuestTag, HostTag>::lookup(const std::vector<MapEntry>& entries, uint32_t id) {
    for (const auto& entry : entries) {
        if (id >= entry.start && id < entry.start + entry.count) {
            switch (entry.kind) {
                case MapEntry::Kind::Range:
                    return entry.target + (id - entry.start);
                case MapEntry::Kind::Squash:
                    return entry.target;
                case MapEntry::Kind::Fail:
                    throw MapError("ID " + std::to_string(id) + " is forbidden by mapping");
            }
        }
    }
    return std::nullopt;
}

template <typename GuestTag, typename HostTag>
std::optional<uint32_t>
SoftIdMap<GuestTag, HostTag>::to_host(uint32_t guest_id) const {
    return lookup(guest_to_host_, guest_id);
}

template <typename GuestTag, typename HostTag>
std::optional<uint32_t>
SoftIdMap<GuestTag, HostTag>::to_guest(uint32_t host_id) const {
    return lookup(host_to_guest_, host_id);
}

// Explicit template instantiations
template class SoftIdMap<GuestUidTag, HostUidTag>;
template class SoftIdMap<GuestGidTag, HostGidTag>;

} // namespace virtiofsd
