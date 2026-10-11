// netlist.cpp - building, checking and levelizing the circuit graph.
#include "netlist.h"

#include <algorithm>

namespace trojanscope {

const char* gateTypeName(GateType type) {
    switch (type) {
    case GateType::Input: return "INPUT";
    case GateType::Buf:   return "BUF";
    case GateType::Not:   return "NOT";
    case GateType::And:   return "AND";
    case GateType::Nand:  return "NAND";
    case GateType::Or:    return "OR";
    case GateType::Nor:   return "NOR";
    case GateType::Xor:   return "XOR";
    case GateType::Xnor:  return "XNOR";
    }
    return "?";
}

NetlistError::NetlistError(ErrorKind kind, int line, const std::string& message)
    : std::runtime_error(line > 0 ? "line " + std::to_string(line) + ": " + message : message),
      kind_(kind),
      line_(line),
      message_(message) {}

std::optional<NetId> Netlist::find(const std::string& name) const {
    const auto it = byName_.find(name);
    if (it == byName_.end()) {
        return std::nullopt;
    }
    return it->second;
}

std::size_t Netlist::primaryOutputCount() const {
    std::size_t count = 0;
    for (NetId id : outputs_) {
        if (nets_[id].isPrimaryOutput) {
            ++count;
        }
    }
    return count;
}

NetId Netlist::addNet(const std::string& name, GateType type, int line) {
    // The single-driver rule is checked here, in one place, so the parser and
    // hand-built test netlists get the same diagnostics.
    const auto existing = byName_.find(name);
    if (existing != byName_.end()) {
        throw NetlistError(ErrorKind::DuplicateDefinition, line,
                           "net '" + name + "' is defined more than once (first definition on line " +
                               std::to_string(nets_[existing->second].line) + ")");
    }
    const NetId id = nets_.size();
    Net net;
    net.name = name;
    net.type = type;
    net.line = line;
    nets_.push_back(std::move(net));
    byName_.emplace(name, id);
    return id;
}

NetId Netlist::addInput(const std::string& name, int line, bool fromFlipFlop) {
    const NetId id = addNet(name, GateType::Input, line);
    nets_[id].isPseudoInput = fromFlipFlop;
    inputs_.push_back(id);
    if (fromFlipFlop) {
        ++flipFlops_;
    }
    return id;
}

NetId Netlist::addGate(const std::string& name, GateType type, int line) {
    if (type == GateType::Input) {
        throw std::logic_error("addGate called with GateType::Input; use addInput");
    }
    return addNet(name, type, line);
}

void Netlist::setFanin(NetId gate, std::vector<NetId> fanin) {
    nets_.at(gate).fanin = std::move(fanin);
}

void Netlist::markOutput(NetId id, bool pseudo, int line) {
    Net& net = nets_.at(id);
    if (!pseudo && net.isPrimaryOutput) {
        throw NetlistError(ErrorKind::DuplicateOutput, line,
                           "net '" + net.name + "' is declared as OUTPUT more than once");
    }
    const bool alreadyListed = net.isPrimaryOutput || net.isPseudoOutput;
    if (pseudo) {
        net.isPseudoOutput = true;
    } else {
        net.isPrimaryOutput = true;
    }
    // A net can be both a primary output and a flip-flop input; list it once.
    if (!alreadyListed) {
        outputs_.push_back(id);
    }
}

void Netlist::finalize() {
    if (inputs_.empty()) {
        throw NetlistError(ErrorKind::EmptyCircuit, 0,
                           "circuit has no inputs (no INPUT(...) declarations and no DFFs)");
    }
    if (outputs_.empty()) {
        throw NetlistError(ErrorKind::EmptyCircuit, 0,
                           "circuit has no outputs (no OUTPUT(...) declarations and no DFFs)");
    }
    for (Net& net : nets_) {
        net.fanout.clear();
    }
    for (NetId id = 0; id < nets_.size(); ++id) {
        const Net& net = nets_[id];
        if (net.type != GateType::Input && net.fanin.empty()) {
            throw NetlistError(ErrorKind::BadFanin, net.line, "gate '" + net.name + "' has no inputs");
        }
        // Fanout is derived from fanin rather than parsed, so the two can never disagree.
        for (NetId source : net.fanin) {
            nets_[source].fanout.push_back(id);
        }
    }
    levelize();
}

void Netlist::levelize() {
    // Kahn's algorithm: a gate becomes ready once every one of its fanins has
    // been placed. pendingFanin counts fanin *entries*, so AND(a, a) waits for
    // two decrements from 'a' - consistent with 'a' appearing twice in fanout.
    std::vector<std::size_t> pendingFanin(nets_.size());
    topoOrder_.clear();
    topoOrder_.reserve(nets_.size());
    for (NetId id = 0; id < nets_.size(); ++id) {
        nets_[id].level = 0;
        pendingFanin[id] = nets_[id].fanin.size();
        if (pendingFanin[id] == 0) {
            topoOrder_.push_back(id);
        }
    }
    // topoOrder_ doubles as the work queue: everything before 'head' is done.
    for (std::size_t head = 0; head < topoOrder_.size(); ++head) {
        const NetId id = topoOrder_[head];
        for (NetId reader : nets_[id].fanout) {
            nets_[reader].level = std::max(nets_[reader].level, nets_[id].level + 1);
            if (--pendingFanin[reader] == 0) {
                topoOrder_.push_back(reader);
            }
        }
    }
    if (topoOrder_.size() != nets_.size()) {
        reportCycle(pendingFanin);
    }
    depth_ = 0;
    for (const Net& net : nets_) {
        depth_ = std::max(depth_, net.level);
    }
}

void Netlist::reportCycle(const std::vector<std::size_t>& pendingFanin) const {
    // Every gate Kahn's algorithm could not place still waits for at least one
    // unplaced fanin. So walking backwards through unplaced fanins can never
    // stop, and in a finite graph it must revisit a gate: that loop is a cycle.
    NetId current = 0;
    while (pendingFanin[current] == 0) {
        ++current;
    }
    std::vector<NetId> path;
    std::vector<long> positionInPath(nets_.size(), -1);
    while (positionInPath[current] < 0) {
        positionInPath[current] = static_cast<long>(path.size());
        path.push_back(current);
        for (NetId source : nets_[current].fanin) {
            if (pendingFanin[source] > 0) {
                current = source;
                break;
            }
        }
    }
    // path runs against the signal direction; reverse the loop part so the
    // message reads in signal-flow order: a -> b -> c -> a.
    std::vector<NetId> cycle(path.begin() + positionInPath[current], path.end());
    std::reverse(cycle.begin(), cycle.end());
    // Start the loop at its earliest-defined gate (ids follow definition
    // order), so the message is stable and points at the first line involved.
    std::rotate(cycle.begin(), std::min_element(cycle.begin(), cycle.end()), cycle.end());
    std::string description;
    for (NetId id : cycle) {
        description += nets_[id].name + " -> ";
    }
    description += nets_[cycle.front()].name;
    throw NetlistError(ErrorKind::CombinationalCycle, nets_[cycle.front()].line,
                       "combinational cycle: " + description +
                           " (feedback must go through a DFF)");
}

}  // namespace trojanscope
