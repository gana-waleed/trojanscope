// test_helpers.h - shared utilities for the tests.
#ifndef TROJANSCOPE_TEST_HELPERS_H
#define TROJANSCOPE_TEST_HELPERS_H

#include <cstdint>
#include <string>
#include <vector>

#include "gate_eval.h"
#include "netlist.h"

#ifndef TROJANSCOPE_SAMPLES_DIR
#define TROJANSCOPE_SAMPLES_DIR "samples"
#endif

inline std::string samplePath(const std::string& fileName) {
    return std::string(TROJANSCOPE_SAMPLES_DIR) + "/" + fileName;
}

// Input assignment number 'pattern': input i gets bit i of the pattern.
inline std::vector<bool> patternInputs(const trojanscope::Netlist& netlist, std::uint64_t pattern) {
    std::vector<bool> values(netlist.inputs().size());
    for (std::size_t i = 0; i < values.size(); ++i) {
        values[i] = ((pattern >> i) & 1) != 0;
    }
    return values;
}

// One-vector-at-a-time reference simulation using evaluateBit: the "truth
// table" the bit-parallel simulator is checked against.
inline std::vector<bool> simulateScalar(const trojanscope::Netlist& netlist, const std::vector<bool>& inputValues) {
    using namespace trojanscope;
    std::vector<bool> value(netlist.netCount(), false);
    for (std::size_t i = 0; i < netlist.inputs().size(); ++i) {
        value[netlist.inputs()[i]] = inputValues[i];
    }
    for (NetId id : netlist.topologicalOrder()) {
        const Net& net = netlist.net(id);
        if (net.type == GateType::Input) {
            continue;
        }
        std::vector<bool> gateInputs;
        for (NetId source : net.fanin) {
            gateInputs.push_back(value[source]);
        }
        value[id] = evaluateBit(net.type, gateInputs);
    }
    return value;
}

inline trojanscope::NetId netId(const trojanscope::Netlist& netlist, const std::string& name) {
    return netlist.find(name).value();  // throws std::bad_optional_access if missing
}

#endif  // TROJANSCOPE_TEST_HELPERS_H
