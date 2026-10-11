// bench_parser.cpp - turns .bench text into a Netlist.
//
// Parsing happens in two phases. Phase 1 checks each line on its own (syntax,
// gate type, input count) and records it as a Statement. Phase 2 builds the
// netlist. The split exists because .bench files may use a net before the line
// that defines it, so names can only be resolved once every line has been read.
#include "bench_parser.h"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <sstream>
#include <vector>

namespace trojanscope {
namespace {

enum class StatementKind { Input, Output, Gate, FlipFlop };

struct Statement {
    StatementKind kind = StatementKind::Gate;
    std::string name;                // net declared or defined by this line
    GateType gateType = GateType::Input;  // only meaningful for Gate
    std::vector<std::string> args;   // gate inputs (Gate / FlipFlop)
    int line = 0;
};

std::string trim(const std::string& text) {
    const auto isSpace = [](unsigned char c) { return std::isspace(c) != 0; };
    auto begin = std::find_if_not(text.begin(), text.end(), isSpace);
    auto end = std::find_if_not(text.rbegin(), text.rend(), isSpace).base();
    return begin < end ? std::string(begin, end) : std::string();
}

std::string toUpper(std::string text) {
    for (char& c : text) {
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    }
    return text;
}

// Net names are free-form in real benchmarks (G1gat, 22, n_12[3], ...), so we
// only forbid the characters that are part of the .bench syntax itself.
bool isValidNetName(const std::string& name) {
    if (name.empty()) {
        return false;
    }
    for (char c : name) {
        if (std::isspace(static_cast<unsigned char>(c)) || c == '(' || c == ')' || c == ',' ||
            c == '=' || c == '#') {
            return false;
        }
    }
    return true;
}

[[noreturn]] void syntaxError(int line, const std::string& message) {
    throw NetlistError(ErrorKind::Syntax, line, message);
}

void requireValidName(const std::string& name, int line, const std::string& where) {
    if (!isValidNetName(name)) {
        syntaxError(line, "invalid net name '" + name + "' " + where);
    }
}

// Splits "KEYWORD(inside)" into its two parts; rejects anything after ')'.
void splitCall(const std::string& text, int line, std::string& keyword, std::string& inside,
               const std::string& expectation) {
    const std::size_t open = text.find('(');
    const std::size_t close = text.rfind(')');
    if (open == std::string::npos || close == std::string::npos || close < open) {
        syntaxError(line, expectation);
    }
    if (!trim(text.substr(close + 1)).empty()) {
        syntaxError(line, "unexpected text after ')'");
    }
    keyword = trim(text.substr(0, open));
    inside = text.substr(open + 1, close - open - 1);
    if (keyword.empty()) {
        syntaxError(line, expectation);
    }
}

Statement parsePortDeclaration(const std::string& text, int line) {
    std::string keyword;
    std::string inside;
    splitCall(text, line, keyword, inside,
              "expected INPUT(name), OUTPUT(name) or 'name = GATE(inputs)'");
    const std::string upper = toUpper(keyword);
    Statement statement;
    if (upper == "INPUT") {
        statement.kind = StatementKind::Input;
    } else if (upper == "OUTPUT") {
        statement.kind = StatementKind::Output;
    } else {
        syntaxError(line, "unknown declaration '" + keyword + "' (expected INPUT or OUTPUT)");
    }
    statement.name = trim(inside);
    requireValidName(statement.name, line, "in " + upper + "(...)");
    statement.line = line;
    return statement;
}

// Returns true and sets the type for combinational gates; returns false for DFF.
// Throws for anything unknown.
bool lookupGateType(const std::string& token, int line, GateType& type) {
    const std::string upper = toUpper(token);
    if (upper == "AND")  { type = GateType::And;  return true; }
    if (upper == "NAND") { type = GateType::Nand; return true; }
    if (upper == "OR")   { type = GateType::Or;   return true; }
    if (upper == "NOR")  { type = GateType::Nor;  return true; }
    if (upper == "XOR")  { type = GateType::Xor;  return true; }
    if (upper == "XNOR") { type = GateType::Xnor; return true; }
    if (upper == "NOT")  { type = GateType::Not;  return true; }
    if (upper == "BUF" || upper == "BUFF") { type = GateType::Buf; return true; }
    if (upper == "DFF")  { return false; }
    throw NetlistError(ErrorKind::UnknownGate, line,
                       "unknown gate type '" + token +
                           "' (supported: AND OR NAND NOR XOR XNOR NOT BUF BUFF DFF)");
}

std::vector<std::string> splitArguments(const std::string& inside, int line, const std::string& gateName) {
    std::vector<std::string> args;
    if (trim(inside).empty()) {
        throw NetlistError(ErrorKind::BadFanin, line, "gate '" + gateName + "' has no inputs");
    }
    std::stringstream stream(inside);
    std::string piece;
    while (std::getline(stream, piece, ',')) {
        args.push_back(trim(piece));
    }
    // getline drops a trailing empty field ("AND(a, b,)"), so catch that case here.
    if (!inside.empty() && trim(inside).back() == ',') {
        args.push_back("");
    }
    for (const std::string& arg : args) {
        if (arg.empty()) {
            syntaxError(line, "empty input name in the input list of '" + gateName + "'");
        }
        requireValidName(arg, line, "in the input list of '" + gateName + "'");
    }
    return args;
}

Statement parseGateDefinition(const std::string& left, const std::string& right, int line) {
    Statement statement;
    statement.line = line;
    statement.name = trim(left);
    requireValidName(statement.name, line, "on the left of '='");
    if (right.find('=') != std::string::npos) {
        syntaxError(line, "more than one '=' on the line");
    }
    std::string typeToken;
    std::string inside;
    splitCall(trim(right), line, typeToken, inside, "expected GATE(inputs) after '='");
    const bool combinational = lookupGateType(typeToken, line, statement.gateType);
    statement.kind = combinational ? StatementKind::Gate : StatementKind::FlipFlop;
    statement.args = splitArguments(inside, line, statement.name);

    const bool singleInput = !combinational || statement.gateType == GateType::Not ||
                             statement.gateType == GateType::Buf;
    if (singleInput && statement.args.size() != 1) {
        throw NetlistError(ErrorKind::BadFanin, line,
                           toUpper(typeToken) + " gate '" + statement.name +
                               "' needs exactly 1 input, got " + std::to_string(statement.args.size()));
    }
    return statement;
}

Statement parseLine(const std::string& text, int line) {
    const std::size_t equals = text.find('=');
    if (equals == std::string::npos) {
        return parsePortDeclaration(text, line);
    }
    return parseGateDefinition(text.substr(0, equals), text.substr(equals + 1), line);
}

NetId resolve(const Netlist& netlist, const std::string& name, int line, const std::string& usage) {
    const std::optional<NetId> id = netlist.find(name);
    if (!id) {
        throw NetlistError(ErrorKind::UndefinedNet, line,
                           "net '" + name + "' " + usage +
                               " is never defined (no INPUT or gate drives it)");
    }
    return *id;
}

Netlist buildNetlist(const std::vector<Statement>& statements) {
    Netlist netlist;
    // Phase 2a: create every driven net first so that forward references work.
    for (const Statement& s : statements) {
        switch (s.kind) {
        case StatementKind::Input:    netlist.addInput(s.name, s.line); break;
        case StatementKind::FlipFlop: netlist.addInput(s.name, s.line, /*fromFlipFlop=*/true); break;
        case StatementKind::Gate:     netlist.addGate(s.name, s.gateType, s.line); break;
        case StatementKind::Output:   break;
        }
    }
    // Phase 2b: every name is known now, so connections can be resolved.
    for (const Statement& s : statements) {
        switch (s.kind) {
        case StatementKind::Gate: {
            std::vector<NetId> fanin;
            for (const std::string& arg : s.args) {
                fanin.push_back(resolve(netlist, arg, s.line, "used by gate '" + s.name + "'"));
            }
            netlist.setFanin(*netlist.find(s.name), std::move(fanin));
            break;
        }
        case StatementKind::FlipFlop: {
            const NetId d = resolve(netlist, s.args[0], s.line, "used by DFF '" + s.name + "'");
            netlist.markOutput(d, /*pseudo=*/true, s.line);
            break;
        }
        case StatementKind::Output:
            netlist.markOutput(resolve(netlist, s.name, s.line, "listed in OUTPUT(...)"),
                               /*pseudo=*/false, s.line);
            break;
        case StatementKind::Input:
            break;
        }
    }
    netlist.finalize();
    return netlist;
}

}  // namespace

Netlist parseBench(std::istream& input) {
    std::vector<Statement> statements;
    std::string raw;
    int line = 0;
    while (std::getline(input, raw)) {
        ++line;
        const std::size_t hash = raw.find('#');
        const std::string text = trim(hash == std::string::npos ? raw : raw.substr(0, hash));
        if (!text.empty()) {
            statements.push_back(parseLine(text, line));
        }
    }
    return buildNetlist(statements);
}

Netlist parseBenchString(const std::string& text) {
    std::istringstream stream(text);
    return parseBench(stream);
}

Netlist parseBenchFile(const std::string& path) {
    std::ifstream file(path);
    if (!file) {
        throw NetlistError(ErrorKind::Io, 0, "cannot open '" + path + "'");
    }
    return parseBench(file);
}

}  // namespace trojanscope
