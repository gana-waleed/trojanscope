// netlist.h - the in-memory model of a gate-level combinational circuit.
//
// Design choice: every net has exactly one driver. A net is either driven from
// outside the circuit (a primary input, or a flip-flop output under the
// full-scan assumption) or it is the output of exactly one gate. Because of that
// one-to-one mapping, a gate and the net it drives share the same NetId, which
// keeps every analysis a simple loop over one array.
#ifndef TROJANSCOPE_NETLIST_H
#define TROJANSCOPE_NETLIST_H

#include <cstddef>
#include <optional>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <vector>

namespace trojanscope {

// Index into the netlist's net table. Plain indices (not pointers) keep the
// data contiguous and make per-net result arrays trivial: result[id].
using NetId = std::size_t;

enum class GateType { Input, Buf, Not, And, Nand, Or, Nor, Xor, Xnor };

// Upper-case name used in reports ("AND", "XNOR", "INPUT", ...).
const char* gateTypeName(GateType type);

// Every kind of problem the parser or the netlist checks can report. Tests use
// the kind instead of matching message text, so messages can be improved freely.
enum class ErrorKind {
    Io,                   // file cannot be opened
    Syntax,               // line is not INPUT(x), OUTPUT(x) or x = GATE(...)
    UnknownGate,          // GATE is not one of the supported types
    BadFanin,             // wrong number of inputs for the gate type
    UndefinedNet,         // a net is read but nothing drives it
    DuplicateDefinition,  // two drivers for the same net
    DuplicateOutput,      // OUTPUT(x) declared twice
    CombinationalCycle,   // feedback loop without a flip-flop
    EmptyCircuit          // no inputs or no outputs at all
};

class NetlistError : public std::runtime_error {
public:
    // line == 0 means the problem concerns the whole file, not one line.
    NetlistError(ErrorKind kind, int line, const std::string& message);

    ErrorKind kind() const { return kind_; }
    int line() const { return line_; }
    // The message without the "line N:" prefix, so callers can format
    // "file:line: error: message" the way compilers do.
    const std::string& message() const { return message_; }

private:
    ErrorKind kind_;
    int line_;
    std::string message_;
};

struct Net {
    std::string name;
    GateType type = GateType::Input;
    std::vector<NetId> fanin;    // nets read by this gate (empty for inputs)
    std::vector<NetId> fanout;   // gates that read this net
    bool isPrimaryOutput = false;
    // Full-scan assumption: a flip-flop is cut open. Its Q pin becomes a
    // pseudo-primary input (fully controllable through the scan chain) and its
    // D pin becomes a pseudo-primary output (fully observable).
    bool isPseudoInput = false;
    bool isPseudoOutput = false;
    int level = 0;  // logic depth: 0 for inputs, 1 + max(fanin level) for gates
    int line = 0;   // source line of the definition, for error messages
};

class Netlist {
public:
    // ---- building (used by the parser, or by tests directly) ----
    NetId addInput(const std::string& name, int line, bool fromFlipFlop = false);
    NetId addGate(const std::string& name, GateType type, int line);
    void setFanin(NetId gate, std::vector<NetId> fanin);
    // pseudo == true means the net feeds a flip-flop D pin.
    void markOutput(NetId net, bool pseudo, int line);
    // Builds fanout lists, checks the circuit is usable and levelizes it.
    // Throws NetlistError (e.g. CombinationalCycle). Call once after building.
    void finalize();

    // ---- queries ----
    std::size_t netCount() const { return nets_.size(); }
    const Net& net(NetId id) const { return nets_.at(id); }
    std::optional<NetId> find(const std::string& name) const;

    // Primary inputs and flip-flop outputs, in declaration order.
    const std::vector<NetId>& inputs() const { return inputs_; }
    // Primary outputs and flip-flop inputs, in declaration order.
    const std::vector<NetId>& outputs() const { return outputs_; }
    // Every net, ordered so that each gate comes after all of its fanins.
    const std::vector<NetId>& topologicalOrder() const { return topoOrder_; }

    bool isOutput(NetId id) const { return nets_[id].isPrimaryOutput || nets_[id].isPseudoOutput; }
    std::size_t gateCount() const { return nets_.size() - inputs_.size(); }
    std::size_t flipFlopCount() const { return flipFlops_; }
    std::size_t primaryInputCount() const { return inputs_.size() - flipFlops_; }
    std::size_t primaryOutputCount() const;
    int depth() const { return depth_; }

private:
    NetId addNet(const std::string& name, GateType type, int line);
    void levelize();
    [[noreturn]] void reportCycle(const std::vector<std::size_t>& pendingFanin) const;

    std::vector<Net> nets_;
    std::unordered_map<std::string, NetId> byName_;
    std::vector<NetId> inputs_;
    std::vector<NetId> outputs_;
    std::vector<NetId> topoOrder_;
    std::size_t flipFlops_ = 0;
    int depth_ = 0;
};

}  // namespace trojanscope

#endif  // TROJANSCOPE_NETLIST_H
