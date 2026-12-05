#pragma once
// ============================================================================
// console.hpp - coloured, thread-safe console output
//
// Colours are plain strings that are blanked when stdout is not a terminal or
// NO_COLOR is set, so piped output and log files stay clean.
// ============================================================================

#include <string>
#include <vector>

namespace netproto {

namespace color {
extern std::string RESET, BOLD, DIM, RED, GREEN, YELLOW, BLUE, MAGENTA, CYAN;
extern std::string BOLD_RED, BOLD_GREEN, BOLD_YELLOW, BOLD_BLUE, BOLD_MAGENTA, BOLD_CYAN, BOLD_WHITE;
void disable();
void auto_configure(bool force_off = false);
} // namespace color

// Writes text under one lock (no interleaving between threads). No newline added.
void say(const std::string& text);
// say() plus a newline.
void sayln(const std::string& text = "");

// "== Title ==" banner in bold cyan.
void heading(const std::string& title);
// "  key ........ value" aligned line.
void kv(const std::string& key, const std::string& value, int width = 22);

// Fixed-width text table. Columns are sized to their widest cell.
class Table {
public:
    explicit Table(std::vector<std::string> headers) : headers_(std::move(headers)) {}
    void row(std::vector<std::string> cells) { rows_.push_back(std::move(cells)); }
    std::string str() const;
    void print() const;

private:
    std::vector<std::string> headers_;
    std::vector<std::vector<std::string>> rows_;
};

// Fixed-point number formatting: fmt(0.36788, 3) == "0.368"
std::string fmt(double v, int decimals = 3);

} // namespace netproto
