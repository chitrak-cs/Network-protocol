// ============================================================================
// console.cpp - colours, headings, aligned key/value lines and tables
// ============================================================================

#include "netproto/core/console.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <mutex>
#include <sstream>
#include <unistd.h>

namespace netproto {

namespace color {
std::string RESET = "\033[0m", BOLD = "\033[1m", DIM = "\033[2m", RED = "\033[31m", GREEN = "\033[32m",
            YELLOW = "\033[33m", BLUE = "\033[34m", MAGENTA = "\033[35m", CYAN = "\033[36m";
std::string BOLD_RED = "\033[1;31m", BOLD_GREEN = "\033[1;32m", BOLD_YELLOW = "\033[1;33m", BOLD_BLUE = "\033[1;34m",
            BOLD_MAGENTA = "\033[1;35m", BOLD_CYAN = "\033[1;36m", BOLD_WHITE = "\033[1;37m";

void disable() {
    for (std::string* s : {&RESET, &BOLD, &DIM, &RED, &GREEN, &YELLOW, &BLUE, &MAGENTA, &CYAN, &BOLD_RED, &BOLD_GREEN,
                           &BOLD_YELLOW, &BOLD_BLUE, &BOLD_MAGENTA, &BOLD_CYAN, &BOLD_WHITE})
        s->clear();
}

void auto_configure(bool force_off) {
    if (force_off || !isatty(STDOUT_FILENO) || std::getenv("NO_COLOR") != nullptr) disable();
}
} // namespace color

namespace {
std::mutex& console_mutex() {
    static std::mutex m;
    return m;
}
} // namespace

void say(const std::string& text) {
    std::lock_guard<std::mutex> lock(console_mutex());
    std::cout << text << std::flush;
}

void sayln(const std::string& text) { say(text + "\n"); }

void heading(const std::string& title) {
    sayln();
    sayln(color::BOLD_CYAN + "== " + title + " ==" + color::RESET);
}

void kv(const std::string& key, const std::string& value, int width) {
    std::string k = "  " + key + " ";
    while (static_cast<int>(k.size()) < width + 2) k += '.';
    sayln(color::DIM + k + color::RESET + " " + value);
}

namespace {
// Printed width of a cell: ANSI colour sequences take no columns, and UTF-8
// continuation bytes do not start a new character.
size_t visible_width(const std::string& s) {
    size_t n = 0;
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '\033') {
            while (i < s.size() && s[i] != 'm') ++i;
            continue;
        }
        if ((static_cast<unsigned char>(s[i]) & 0xC0) != 0x80) ++n;
    }
    return n;
}
} // namespace

std::string Table::str() const {
    std::vector<size_t> w(headers_.size(), 0);
    for (size_t i = 0; i < headers_.size(); ++i) w[i] = visible_width(headers_[i]);
    for (const auto& r : rows_)
        for (size_t i = 0; i < r.size() && i < w.size(); ++i) w[i] = std::max(w[i], visible_width(r[i]));

    auto line = [&](const std::vector<std::string>& cells) {
        std::string s = "  ";
        for (size_t i = 0; i < w.size(); ++i) {
            std::string c = i < cells.size() ? cells[i] : "";
            s += c + std::string(w[i] - visible_width(c) + 2, ' ');
        }
        while (!s.empty() && s.back() == ' ') s.pop_back();
        return s + "\n";
    };
    std::string out = color::BOLD + line(headers_) + color::RESET;
    std::string rule = "  ";
    for (size_t i = 0; i < w.size(); ++i) rule += std::string(w[i], '-') + (i + 1 < w.size() ? "  " : "");
    out += rule + "\n";
    for (const auto& r : rows_) out += line(r);
    return out;
}

void Table::print() const { say(str()); }

std::string fmt(double v, int decimals) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.*f", decimals, v);
    return buf;
}

} // namespace netproto
