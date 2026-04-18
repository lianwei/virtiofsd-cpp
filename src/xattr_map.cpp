#include "virtiofsd/xattr_map.h"

#include <cstring>
#include <stdexcept>
#include <sstream>

namespace virtiofsd {

namespace {

std::vector<std::string> split_rule_fields(const std::string& rule) {
    if (rule.empty()) {
        return {};
    }
    char sep = rule[0];
    std::vector<std::string> fields;
    size_t start = 1;
    while (start <= rule.size()) {
        size_t end = rule.find(sep, start);
        if (end == std::string::npos) {
            fields.push_back(rule.substr(start));
            break;
        }
        fields.push_back(rule.substr(start, end - start));
        start = end + 1;
    }
    if (!fields.empty() && fields.back().empty()) {
        fields.pop_back();
    }
    return fields;
}

bool starts_with(const std::string& str, const std::string& prefix) {
    return str.size() >= prefix.size() &&
           str.compare(0, prefix.size(), prefix) == 0;
}

std::vector<std::string> extract_xattr_names(const std::vector<uint8_t>& buf) {
    std::vector<std::string> names;
    size_t start = 0;
    for (size_t i = 0; i < buf.size(); ++i) {
        if (buf[i] == 0) {
            if (i > start) {
                names.emplace_back(
                    reinterpret_cast<const char*>(buf.data() + start),
                    i - start);
            }
            start = i + 1;
        }
    }
    return names;
}

}  // namespace

XattrMap XattrMap::parse(const std::string& rule_string) {
    XattrMap map;

    auto parse_rule_type = [](const std::string& s) -> RuleType {
        if (s == "prefix") return RuleType::Prefix;
        if (s == "ok") return RuleType::Ok;
        if (s == "bad") return RuleType::Bad;
        if (s == "unsupported") return RuleType::Unsupported;
        if (s == "map") return RuleType::Map;
        throw std::invalid_argument("unknown xattr rule type: " + s);
    };

    auto parse_scope = [](const std::string& s) -> Scope {
        if (s == "client") return Scope::Client;
        if (s == "server") return Scope::Server;
        if (s == "all") return Scope::All;
        throw std::invalid_argument("unknown xattr scope: " + s);
    };

    std::istringstream stream(rule_string);
    std::string line;
    while (std::getline(stream, line)) {
        if (line.empty()) {
            continue;
        }

        auto fields = split_rule_fields(line);
        if (fields.size() < 2) {
            throw std::invalid_argument(
                "xattr rule needs at least type and scope: " + line);
        }

        Rule rule;
        rule.type = parse_rule_type(fields[0]);
        rule.scope = parse_scope(fields[1]);
        rule.key = (fields.size() > 2) ? fields[2] : "";
        rule.prepend = (fields.size() > 3) ? fields[3] : "";

        map.rules_.push_back(std::move(rule));
    }

    return map;
}

std::pair<XattrMap::AppliedRule, std::string> XattrMap::map_client_xattr(
    const std::string& name) const {
    for (const auto& rule : rules_) {
        if (rule.scope != Scope::Client && rule.scope != Scope::All) {
            continue;
        }

        switch (rule.type) {
            case RuleType::Prefix:
                if (starts_with(name, rule.key)) {
                    return {AppliedRule::Pass, rule.prepend + name};
                }
                break;

            case RuleType::Ok:
                if (starts_with(name, rule.key)) {
                    return {AppliedRule::Pass, name};
                }
                break;

            case RuleType::Bad:
                if (starts_with(name, rule.key)) {
                    return {AppliedRule::Deny, ""};
                }
                break;

            case RuleType::Unsupported:
                if (starts_with(name, rule.key)) {
                    return {AppliedRule::Unsupported, ""};
                }
                break;

            case RuleType::Map:
                if (name == rule.key) {
                    return {AppliedRule::Pass, rule.prepend};
                }
                break;
        }
    }

    // Default: deny if rules exist, pass-through if no rules
    return {AppliedRule::Deny, ""};
}

std::pair<XattrMap::AppliedRule, std::string> XattrMap::map_server_xattr(
    const std::string& name) const {
    for (const auto& rule : rules_) {
        if (rule.scope != Scope::Server && rule.scope != Scope::All) {
            continue;
        }

        switch (rule.type) {
            case RuleType::Prefix:
                // Reverse mapping: strip prepend prefix, return with key
                if (starts_with(name, rule.prepend)) {
                    std::string stripped = name.substr(rule.prepend.size());
                    if (starts_with(stripped, rule.key)) {
                        return {AppliedRule::Pass, stripped};
                    }
                }
                break;

            case RuleType::Ok:
                if (starts_with(name, rule.key)) {
                    return {AppliedRule::Pass, name};
                }
                break;

            case RuleType::Bad:
                if (starts_with(name, rule.key)) {
                    return {AppliedRule::Deny, ""};
                }
                break;

            case RuleType::Unsupported:
                if (starts_with(name, rule.key)) {
                    return {AppliedRule::Unsupported, ""};
                }
                break;

            case RuleType::Map:
                if (name == rule.prepend) {
                    return {AppliedRule::Pass, rule.key};
                }
                break;
        }
    }

    return {AppliedRule::Deny, ""};
}

std::vector<uint8_t> XattrMap::map_server_xattrlist(
    const std::vector<uint8_t>& names) const {
    auto xattr_names = extract_xattr_names(names);
    std::vector<uint8_t> result;

    for (const auto& name : xattr_names) {
        auto [rule, mapped_name] = map_server_xattr(name);
        if (rule == AppliedRule::Pass) {
            result.insert(result.end(), mapped_name.begin(), mapped_name.end());
            result.push_back(0);  // NUL terminator
        }
    }

    return result;
}

}  // namespace virtiofsd
