#pragma once

#include <algorithm>
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include "virtiofsd/oslib.h"

namespace virtiofsd {

template <typename Guest, typename Host>
class IdMap {
public:
    // Create an empty (identity) mapping
    static IdMap empty() { return IdMap{}; }

    // Parse from CLI format strings
    static IdMap parse(const std::vector<std::string>& rules);

    // Translate guest → host. Returns identity if no mapping.
    Host map_guest(Guest id) const;

    // Translate host → guest. Returns identity if no mapping.
    Guest map_host(Host id) const;

    bool is_empty() const { return guest_to_host_.empty(); }

private:
    enum class MapType { Range, Squash, Fail };

    struct MapEntry {
        MapType type;
        uint32_t from_start;
        uint32_t from_end;  // inclusive
        uint32_t to_base;
    };

    // Sorted by from_start for binary search
    std::vector<MapEntry> guest_to_host_;
    std::vector<MapEntry> host_to_guest_;

    static std::optional<MapEntry> find_entry(
        const std::vector<MapEntry>& entries, uint32_t id);

    // Helper to parse a single rule token
    static uint32_t parse_uint(const std::string& s);

    // Parse colon-separated key:value pairs from a rule string
    struct ParsedRule {
        std::string type;
        uint32_t guest_start = 0;
        uint32_t host_start = 0;
        uint32_t count = 1;
    };
    static ParsedRule parse_rule(const std::string& rule);
};

// ---------------------------------------------------------------------------
// Template implementation
// ---------------------------------------------------------------------------

template <typename Guest, typename Host>
uint32_t IdMap<Guest, Host>::parse_uint(const std::string& s) {
    return static_cast<uint32_t>(std::stoul(s));
}

template <typename Guest, typename Host>
auto IdMap<Guest, Host>::parse_rule(const std::string& rule) -> ParsedRule {
    // Rule format: ":type:guest:G:host:H:count:N:" or similar
    // The first character is the separator
    if (rule.empty()) {
        throw std::invalid_argument("empty id map rule");
    }

    char sep = rule[0];
    std::vector<std::string> tokens;
    size_t start = 1;
    while (start <= rule.size()) {
        size_t end = rule.find(sep, start);
        if (end == std::string::npos) {
            tokens.push_back(rule.substr(start));
            break;
        }
        tokens.push_back(rule.substr(start, end - start));
        start = end + 1;
    }
    // Remove trailing empty token
    if (!tokens.empty() && tokens.back().empty()) {
        tokens.pop_back();
    }

    ParsedRule pr;
    if (tokens.empty()) {
        throw std::invalid_argument("id map rule has no type");
    }

    // First token might be a compound type like "squash-guest" or
    // "forbid-guest" or "bidirectional"
    std::string first = tokens[0];

    // Determine type and parse remaining key-value pairs
    if (first == "bidirectional") {
        pr.type = "bidirectional";
    } else if (first.find("squash-guest") != std::string::npos ||
               first == "squash-guest") {
        pr.type = "squash-guest";
    } else if (first.find("forbid-guest") != std::string::npos ||
               first == "forbid-guest") {
        pr.type = "forbid-guest";
    } else {
        // Default: "guest" as first key means a normal range mapping
        pr.type = "range";
        // If first token is "guest", the value follows
        if (first == "guest") {
            // Reparse: tokens are key-value pairs
        }
    }

    // Parse remaining key:value pairs
    for (size_t i = (pr.type == "range" ? 0 : 1); i + 1 < tokens.size();
         i += 2) {
        const auto& key = tokens[i];
        const auto& val = tokens[i + 1];
        if (key == "guest") {
            pr.guest_start = parse_uint(val);
        } else if (key == "host") {
            pr.host_start = parse_uint(val);
        } else if (key == "count") {
            pr.count = parse_uint(val);
        }
    }

    // For squash-guest and forbid-guest, the guest start may appear
    // right after the type token
    if (pr.type == "squash-guest" || pr.type == "forbid-guest") {
        // Already parsed via key-value pairs above
    }

    return pr;
}

template <typename Guest, typename Host>
IdMap<Guest, Host> IdMap<Guest, Host>::parse(
    const std::vector<std::string>& rules) {
    IdMap map;

    for (const auto& rule_str : rules) {
        auto pr = parse_rule(rule_str);

        if (pr.type == "range" || pr.type == "bidirectional") {
            // Guest → Host: Range mapping
            MapEntry g2h;
            g2h.type = MapType::Range;
            g2h.from_start = pr.guest_start;
            g2h.from_end = pr.guest_start + pr.count - 1;
            g2h.to_base = pr.host_start;
            map.guest_to_host_.push_back(g2h);

            if (pr.type == "bidirectional") {
                // Host → Guest: Range mapping (reverse)
                MapEntry h2g;
                h2g.type = MapType::Range;
                h2g.from_start = pr.host_start;
                h2g.from_end = pr.host_start + pr.count - 1;
                h2g.to_base = pr.guest_start;
                map.host_to_guest_.push_back(h2g);
            }
        } else if (pr.type == "squash-guest") {
            MapEntry e;
            e.type = MapType::Squash;
            e.from_start = pr.guest_start;
            e.from_end = pr.guest_start + pr.count - 1;
            e.to_base = pr.host_start;
            map.guest_to_host_.push_back(e);
        } else if (pr.type == "forbid-guest") {
            MapEntry e;
            e.type = MapType::Fail;
            e.from_start = pr.guest_start;
            e.from_end = pr.guest_start + pr.count - 1;
            e.to_base = 0;
            map.guest_to_host_.push_back(e);
        }
    }

    // Sort entries by from_start for binary search
    auto sorter = [](const MapEntry& a, const MapEntry& b) {
        return a.from_start < b.from_start;
    };
    std::sort(map.guest_to_host_.begin(), map.guest_to_host_.end(), sorter);
    std::sort(map.host_to_guest_.begin(), map.host_to_guest_.end(), sorter);

    return map;
}

template <typename Guest, typename Host>
std::optional<typename IdMap<Guest, Host>::MapEntry>
IdMap<Guest, Host>::find_entry(const std::vector<MapEntry>& entries,
                               uint32_t id) {
    // Binary search for the entry containing id
    auto it = std::upper_bound(
        entries.begin(), entries.end(), id,
        [](uint32_t val, const MapEntry& e) { return val < e.from_start; });

    if (it != entries.begin()) {
        --it;
        if (id >= it->from_start && id <= it->from_end) {
            return *it;
        }
    }

    return std::nullopt;
}

template <typename Guest, typename Host>
Host IdMap<Guest, Host>::map_guest(Guest id) const {
    if (guest_to_host_.empty()) {
        return Host(id.value);  // Identity mapping
    }

    auto entry = find_entry(guest_to_host_, id.value);
    if (!entry) {
        return Host(id.value);  // No match, identity
    }

    switch (entry->type) {
        case MapType::Range:
            return Host(entry->to_base + id.value - entry->from_start);
        case MapType::Squash:
            return Host(entry->to_base);
        case MapType::Fail:
            throw std::runtime_error("ID mapping forbidden for guest id " +
                                     std::to_string(id.value));
    }

    return Host(id.value);  // unreachable
}

template <typename Guest, typename Host>
Guest IdMap<Guest, Host>::map_host(Host id) const {
    if (host_to_guest_.empty()) {
        return Guest(id.value);  // Identity mapping
    }

    auto entry = find_entry(host_to_guest_, id.value);
    if (!entry) {
        return Guest(id.value);  // No match, identity
    }

    switch (entry->type) {
        case MapType::Range:
            return Guest(entry->to_base + id.value - entry->from_start);
        case MapType::Squash:
            return Guest(entry->to_base);
        case MapType::Fail:
            throw std::runtime_error("ID mapping forbidden for host id " +
                                     std::to_string(id.value));
    }

    return Guest(id.value);  // unreachable
}

// Explicit instantiations
using UidMap = IdMap<oslib::GuestUid, oslib::HostUid>;
using GidMap = IdMap<oslib::GuestGid, oslib::HostGid>;

}  // namespace virtiofsd
