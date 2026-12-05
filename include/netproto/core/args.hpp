#pragma once
// ============================================================================
// args.hpp - "--key value" and "--flag" command-line options for demos
//
// Bad numbers do not abort: get_int/get_double fall back to the default and
// record an error that the CLI prints, so a typo never crashes a demo.
// ============================================================================

#include <map>
#include <string>
#include <vector>

namespace netproto {

class Args {
public:
    Args() = default;
    // argv[first..argc) are parsed. A "--key" followed by a non-option is a value,
    // otherwise it is a flag. "--key=value" is also accepted. Other words are positional.
    Args(int argc, char** argv, int first = 1);
    static Args from(const std::vector<std::string>& words);

    bool has(const std::string& key) const { return opts_.count(key) > 0; }
    bool flag(const std::string& key) const;
    std::string get_string(const std::string& key, const std::string& def = "") const;
    int get_int(const std::string& key, int def) const;
    double get_double(const std::string& key, double def) const;
    const std::vector<std::string>& positional() const { return pos_; }

    // Errors found while converting values ("--stations: 'x' is not a number").
    const std::vector<std::string>& errors() const { return errors_; }

private:
    void parse(const std::vector<std::string>& w);
    std::map<std::string, std::string> opts_;
    std::vector<std::string> pos_;
    mutable std::vector<std::string> errors_;
};

} // namespace netproto
