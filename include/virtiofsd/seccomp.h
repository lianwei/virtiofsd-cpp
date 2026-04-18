#pragma once

namespace virtiofsd {

// Enable seccomp filter. Call after all initialization is done.
// allow_remote_logging: if true, allows SYS_sendto for syslog
// Throws std::system_error on failure.
void enable_seccomp(bool allow_remote_logging = false);

}  // namespace virtiofsd
