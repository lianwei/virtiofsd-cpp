#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace virtiofsd {

class XattrMap {
public:
    enum class AppliedRule { Pass, Deny, Unsupported };

    // Parse xattrmap rule string (format: ":type:scope:key:prepend:")
    static XattrMap parse(const std::string& rule_string);

    // Map a guest xattr name for set/get operations
    std::pair<AppliedRule, std::string> map_client_xattr(
        const std::string& name) const;

    // Filter/translate xattr names in listxattr response
    std::vector<uint8_t> map_server_xattrlist(
        const std::vector<uint8_t>& names) const;

    // Map a server (host) xattr name back for getxattr response
    std::pair<AppliedRule, std::string> map_server_xattr(
        const std::string& name) const;

    bool empty() const { return rules_.empty(); }

private:
    enum class RuleType { Prefix, Ok, Bad, Unsupported, Map };
    enum class Scope { Client, Server, All };

    struct Rule {
        RuleType type;
        Scope scope;
        std::string key;
        std::string prepend;
    };

    std::vector<Rule> rules_;
};

}  // namespace virtiofsd
