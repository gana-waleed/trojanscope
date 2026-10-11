// text_format.h - escaping and number formatting shared by all report writers.
#ifndef TROJANSCOPE_TEXT_FORMAT_H
#define TROJANSCOPE_TEXT_FORMAT_H

#include <cstdint>
#include <ostream>
#include <string>
#include <vector>

namespace trojanscope {

// Net names come from an untrusted input file, so every writer escapes them
// for its own output language before printing.
std::string htmlEscape(const std::string& text);   // & < > " '
std::string dotEscape(const std::string& text);    // for use inside "..." in Graphviz
std::string jsonEscape(const std::string& text);   // for use inside "..." in JSON

std::string formatFixed(double value, int decimals);
std::string formatCount(std::uint64_t value);       // 1000000 -> "1,000,000"
std::string formatDuration(double seconds);         // "850 us", "12.3 ms", "1.24 s"
std::string formatRate(double perSecond);           // 83100000 -> "83.1 M", 950 -> "950"

// Left/right aligned plain-text table for the console report.
class TextTable {
public:
    enum class Align { Left, Right };

    void addColumn(const std::string& header, Align align);
    void addRow(std::vector<std::string> cells);
    void print(std::ostream& out, const std::string& indent) const;

private:
    std::vector<std::string> headers_;
    std::vector<Align> aligns_;
    std::vector<std::vector<std::string>> rows_;
};

}  // namespace trojanscope

#endif  // TROJANSCOPE_TEXT_FORMAT_H
