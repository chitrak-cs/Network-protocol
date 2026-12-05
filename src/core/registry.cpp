// ============================================================================
// registry.cpp - demo lookup
// ============================================================================

#include "netproto/core/registry.hpp"

namespace netproto {

const Demo* Registry::find(const std::string& name) const {
    for (const Demo& d : demos_)
        if (d.name == name) return &d;
    return nullptr;
}

} // namespace netproto
