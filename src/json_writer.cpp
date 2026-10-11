// json_writer.cpp
#include "json_writer.h"

#include <cmath>
#include <iomanip>
#include <sstream>

#include "text_format.h"

namespace trojanscope {

void JsonWriter::newline() {
    out_ << '\n' << std::string(scopes_.size() * 2, ' ');
}

// Writes the separator that belongs before a new value or key: nothing after
// a key, otherwise a comma if the scope already has content, plus a line break
// in multi-line scopes.
void JsonWriter::beforeValue() {
    if (afterKey_) {
        afterKey_ = false;
        return;
    }
    if (scopes_.empty()) {
        return;
    }
    Scope& scope = scopes_.back();
    if (!scope.empty) {
        out_ << (scope.compact ? ", " : ",");
    }
    if (!scope.compact) {
        newline();
    }
    scope.empty = false;
}

void JsonWriter::open(char bracket, bool compact) {
    beforeValue();
    out_ << bracket;
    // A compact parent forces compact children; mixing would look broken.
    const bool parentCompact = !scopes_.empty() && scopes_.back().compact;
    scopes_.push_back({compact || parentCompact, true});
}

void JsonWriter::close(char bracket) {
    const Scope scope = scopes_.back();
    scopes_.pop_back();
    if (!scope.compact && !scope.empty) {
        newline();
    }
    out_ << bracket;
    if (scopes_.empty()) {
        out_ << '\n';
    }
}

void JsonWriter::beginObject(bool compact) { open('{', compact); }
void JsonWriter::endObject() { close('}'); }
void JsonWriter::beginArray(bool compact) { open('[', compact); }
void JsonWriter::endArray() { close(']'); }

void JsonWriter::key(const std::string& name) {
    beforeValue();
    out_ << '"' << jsonEscape(name) << "\": ";
    afterKey_ = true;
}

void JsonWriter::string(const std::string& value) {
    beforeValue();
    out_ << '"' << jsonEscape(value) << '"';
}

void JsonWriter::number(double value) {
    beforeValue();
    if (!std::isfinite(value)) {
        out_ << "null";  // JSON has no representation for NaN or infinity
        return;
    }
    std::ostringstream text;
    text << std::setprecision(10) << value;
    out_ << text.str();
}

void JsonWriter::integer(long long value) {
    beforeValue();
    out_ << value;
}

void JsonWriter::boolean(bool value) {
    beforeValue();
    out_ << (value ? "true" : "false");
}

void JsonWriter::null() {
    beforeValue();
    out_ << "null";
}

}  // namespace trojanscope
