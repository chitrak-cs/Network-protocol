// ============================================================================
// args.cpp - option parsing for demos
// ============================================================================

#include "netproto/core/args.hpp"

#include <stdexcept>

namespace netproto {

Args::Args(int argc, char** argv, int first) {
    std::vector<std::string> w;
    for (int i = first; i < argc; ++i) w.emplace_back(argv[i]);
    parse(w);
}

Args Args::from(const std::vector<std::string>& words) {
    Args a;
    a.parse(words);
    return a;
}

void Args::parse(const std::vector<std::string>& w) {
    for (size_t i = 0; i < w.size(); ++i) {
        const std::string& s = w[i];
        if (s.size() > 2 && s.compare(0, 2, "--") == 0) {
            std::string key = s.substr(2);
            size_t eq = key.find('=');
            if (eq != std::string::npos) {
                opts_[key.substr(0, eq)] = key.substr(eq + 1);
            } else if (i + 1 < w.size() && (w[i + 1].size() < 2 || w[i + 1].compare(0, 2, "--") != 0)) {
                opts_[key] = w[++i];
            } else {
                opts_[key] = "";
            }
        } else {
            pos_.push_back(s);
        }
    }
}

bool Args::flag(const std::string& key) const {
    auto it = opts_.find(key);
    if (it == opts_.end()) return false;
    return it->second != "0" && it->second != "false" && it->second != "no";
}

std::string Args::get_string(const std::string& key, const std::string& def) const {
    auto it = opts_.find(key);
    return it == opts_.end() || it->second.empty() ? def : it->second;
}

int Args::get_int(const std::string& key, int def) const {
    auto it = opts_.find(key);
    if (it == opts_.end()) return def;
    try {
        size_t pos = 0;
        long v = std::stol(it->second, &pos, 0);
        if (pos == it->second.size()) return static_cast<int>(v);
    } catch (...) {
    }
    errors_.push_back("--" + key + ": '" + it->second + "' is not an integer, using " + std::to_string(def));
    return def;
}

double Args::get_double(const std::string& key, double def) const {
    auto it = opts_.find(key);
    if (it == opts_.end()) return def;
    try {
        size_t pos = 0;
        double v = std::stod(it->second, &pos);
        if (pos == it->second.size()) return v;
    } catch (...) {
    }
    errors_.push_back("--" + key + ": '" + it->second + "' is not a number, using " + std::to_string(def));
    return def;
}

} // namespace netproto
