#include "virtiofsd/id_map.h"

namespace virtiofsd {

// Explicit template instantiations so the linker can find them
template class IdMap<oslib::GuestUid, oslib::HostUid>;
template class IdMap<oslib::GuestGid, oslib::HostGid>;

}  // namespace virtiofsd
