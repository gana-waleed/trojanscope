// json_writer.h - a minimal streaming JSON writer.
//
// It tracks commas and indentation so the report code only says *what* to
// write. Objects/arrays opened with compact = true are written on one line,
// which keeps the per-net records of a 100k-gate circuit at one line each.
#ifndef TROJANSCOPE_JSON_WRITER_H
#define TROJANSCOPE_JSON_WRITER_H

#include <ostream>
#include <string>
#include <vector>

namespace trojanscope {

class JsonWriter {
public:
    explicit JsonWriter(std::ostream& out) : out_(out) {}

    void beginObject(bool compact = false);
    void endObject();
    void beginArray(bool compact = false);
    void endArray();

    // Inside an object every value must be preceded by key().
    void key(const std::string& name);

    // Distinct names instead of overloads avoid ambiguous calls with size_t,
    // int and bool arguments.
    void string(const std::string& value);
    void number(double value);      // NaN / infinity are written as null
    void integer(long long value);
    void boolean(bool value);
    void null();

private:
    struct Scope {
        bool compact;
        bool empty;
    };

    void beforeValue();
    void open(char bracket, bool compact);
    void close(char bracket);
    void newline();

    std::ostream& out_;
    std::vector<Scope> scopes_;
    bool afterKey_ = false;
};

}  // namespace trojanscope

#endif  // TROJANSCOPE_JSON_WRITER_H
