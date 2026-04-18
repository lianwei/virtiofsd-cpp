#pragma once

#include <cstdint>
#include <string>
#include <sys/types.h>

namespace virtiofsd {

// Write PID file with advisory locking
int write_pid_file(const char* path);

// Fork with parent death detection (PR_SET_PDEATHSIG + pidfd)
pid_t sfork();

// Wait for child process, drop capabilities, exit with child status
[[noreturn]] void wait_for_child(pid_t pid);

// Capability helpers
void add_cap_to_eff(int cap);
void drop_capabilities();

// ID map parsing for namespace setup
struct NsUidMap { uint32_t inside, outside, count; };
struct NsGidMap { uint32_t inside, outside, count; };
NsUidMap parse_uid_map(const std::string& s);
NsGidMap parse_gid_map(const std::string& s);

}  // namespace virtiofsd
