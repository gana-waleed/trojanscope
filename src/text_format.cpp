// text_format.cpp - escaping, number formatting and the console table.
#include "text_format.h"

#include <algorithm>
#include <cstdio>
#include <iomanip>
#include <sstream>

namespace trojanscope {

std::string htmlEscape(const std::string& text) {
    std::string out;
    out.reserve(text.size());
    for (char c : text) {
        switch (c) {
        case '&':  out += "&amp;"; break;
        case '<':  out += "&lt;"; break;
        case '>':  out += "&gt;"; break;
        case '"':  out += "&quot;"; break;
        case '\'': out += "&#39;"; break;
        default:   out += c; break;
        }
    }
    return out;
}

std::string dotEscape(const std::string& text) {
    std::string out;
    for (char c : text) {
        if (c == '"' || c == '\\') {
            out += '\\';
        }
        out += c;
    }
    return out;
}

std::string jsonEscape(const std::string& text) {
    std::string out;
    for (char c : text) {
        const unsigned char u = static_cast<unsigned char>(c);
        switch (c) {
        case '"':  out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (u < 0x20) {
                // Other control characters must be written as \u00XX in JSON.
                char buffer[8];
                std::snprintf(buffer, sizeof buffer, "\\u%04x", static_cast<unsigned>(u));
                out += buffer;
            } else {
                out += c;  // UTF-8 bytes >= 0x80 pass through unchanged
            }
        }
    }
    return out;
}

std::string formatFixed(double value, int decimals) {
    std::ostringstream out;
    out << std::fixed << std::setprecision(decimals) << value;
    return out.str();
}

std::string formatCount(std::uint64_t value) {
    std::string digits = std::to_string(value);
    std::string out;
    const std::size_t lead = digits.size() % 3;
    for (std::size_t i = 0; i < digits.size(); ++i) {
        if (i != 0 && (i % 3) == lead % 3) {
            out += ',';
        }
        out += digits[i];
    }
    return out;
}

std::string formatDuration(double seconds) {
    if (seconds < 1e-3) {
        return formatFixed(seconds * 1e6, 0) + " us";
    }
    if (seconds < 1.0) {
        return formatFixed(seconds * 1e3, 1) + " ms";
    }
    return formatFixed(seconds, 2) + " s";
}

std::string formatRate(double perSecond) {
    if (perSecond >= 1e9) {
        return formatFixed(perSecond / 1e9, 2) + " G";
    }
    if (perSecond >= 1e6) {
        return formatFixed(perSecond / 1e6, 1) + " M";
    }
    if (perSecond >= 1e3) {
        return formatFixed(perSecond / 1e3, 1) + " k";
    }
    return formatFixed(perSecond, 0);
}

void TextTable::addColumn(const std::string& header, Align align) {
    headers_.push_back(header);
    aligns_.push_back(align);
}

void TextTable::addRow(std::vector<std::string> cells) {
    cells.resize(headers_.size());
    rows_.push_back(std::move(cells));
}

void TextTable::print(std::ostream& out, const std::string& indent) const {
    std::vector<std::size_t> widths(headers_.size());
    for (std::size_t c = 0; c < headers_.size(); ++c) {
        widths[c] = headers_[c].size();
        for (const auto& row : rows_) {
            widths[c] = std::max(widths[c], row[c].size());
        }
    }
    const auto printRow = [&](const std::vector<std::string>& cells) {
        std::string line = indent;
        for (std::size_t c = 0; c < cells.size(); ++c) {
            const std::string padding(widths[c] - cells[c].size(), ' ');
            line += aligns_[c] == Align::Right ? padding + cells[c] : cells[c] + padding;
            if (c + 1 < cells.size()) {
                line += "  ";
            }
        }
        // Trailing spaces from a left-aligned last column are just noise.
        line.erase(line.find_last_not_of(' ') + 1);
        out << line << '\n';
    };
    printRow(headers_);
    for (const auto& row : rows_) {
        printRow(row);
    }
}

}  // namespace trojanscope
