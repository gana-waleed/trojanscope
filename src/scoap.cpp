// scoap.cpp - controllability forward, observability backward.
#include "scoap.h"

#include <algorithm>

namespace trojanscope {

ScoapCost addCost(ScoapCost a, ScoapCost b) {
    if (a > kInfiniteCost - b) {
        return kInfiniteCost;  // saturate (this also covers a or b being infinite)
    }
    return a + b;
}

namespace {

struct Controllability {
    ScoapCost zero;
    ScoapCost one;
};

// For XOR the output value is the parity of the inputs. We fold the inputs in
// one by one and keep the cheapest way to make the running parity 0 and 1:
// parity 0 = (0 so far and next input 0) or (1 so far and next input 1).
Controllability xorParityCost(const Net& gate, const ScoapResult& r) {
    ScoapCost parity0 = r.cc0[gate.fanin[0]];
    ScoapCost parity1 = r.cc1[gate.fanin[0]];
    for (std::size_t i = 1; i < gate.fanin.size(); ++i) {
        const ScoapCost in0 = r.cc0[gate.fanin[i]];
        const ScoapCost in1 = r.cc1[gate.fanin[i]];
        const ScoapCost next0 = std::min(addCost(parity0, in0), addCost(parity1, in1));
        const ScoapCost next1 = std::min(addCost(parity0, in1), addCost(parity1, in0));
        parity0 = next0;
        parity1 = next1;
    }
    return {parity0, parity1};
}

// Standard SCOAP rules. The "+ 1" counts the gate itself (one level of logic).
// "min" = one input is enough (the controlling value); "sum" = every input
// must be set (the non-controlling value).
Controllability gateControllability(const Net& gate, const ScoapResult& r) {
    ScoapCost sum0 = 0, sum1 = 0;
    ScoapCost min0 = kInfiniteCost, min1 = kInfiniteCost;
    for (NetId in : gate.fanin) {
        sum0 = addCost(sum0, r.cc0[in]);
        sum1 = addCost(sum1, r.cc1[in]);
        min0 = std::min(min0, r.cc0[in]);
        min1 = std::min(min1, r.cc1[in]);
    }
    switch (gate.type) {
    case GateType::Buf:  return {addCost(min0, 1), addCost(min1, 1)};
    case GateType::Not:  return {addCost(min1, 1), addCost(min0, 1)};
    case GateType::And:  return {addCost(min0, 1), addCost(sum1, 1)};  // one 0 / all 1s
    case GateType::Nand: return {addCost(sum1, 1), addCost(min0, 1)};
    case GateType::Or:   return {addCost(sum0, 1), addCost(min1, 1)};  // all 0s / one 1
    case GateType::Nor:  return {addCost(min1, 1), addCost(sum0, 1)};
    case GateType::Xor: {
        const Controllability parity = xorParityCost(gate, r);
        return {addCost(parity.zero, 1), addCost(parity.one, 1)};
    }
    case GateType::Xnor: {
        const Controllability parity = xorParityCost(gate, r);
        return {addCost(parity.one, 1), addCost(parity.zero, 1)};
    }
    case GateType::Input: break;
    }
    return {1, 1};
}

// To observe input 'position' through a gate, every other ("side") input must
// hold the value that lets it pass: 1 for AND/NAND, 0 for OR/NOR, and either
// value for XOR/XNOR (so the cheaper one).
ScoapCost sideInputCost(const Net& gate, std::size_t position, const ScoapResult& r) {
    ScoapCost total = 0;
    for (std::size_t j = 0; j < gate.fanin.size(); ++j) {
        if (j == position) {
            continue;
        }
        const NetId side = gate.fanin[j];
        switch (gate.type) {
        case GateType::And:
        case GateType::Nand: total = addCost(total, r.cc1[side]); break;
        case GateType::Or:
        case GateType::Nor:  total = addCost(total, r.cc0[side]); break;
        case GateType::Xor:
        case GateType::Xnor: total = addCost(total, std::min(r.cc0[side], r.cc1[side])); break;
        case GateType::Buf:
        case GateType::Not:
        case GateType::Input: break;  // single-input gates have no side inputs
        }
    }
    return total;
}

}  // namespace

ScoapResult computeScoap(const Netlist& netlist) {
    const std::size_t n = netlist.netCount();
    ScoapResult r;
    r.cc0.assign(n, 1);
    r.cc1.assign(n, 1);
    r.co.assign(n, kInfiniteCost);

    // Controllability flows from inputs to outputs: topological order.
    for (NetId id : netlist.topologicalOrder()) {
        const Net& net = netlist.net(id);
        if (net.type == GateType::Input) {
            continue;  // inputs keep CC0 = CC1 = 1
        }
        const Controllability c = gateControllability(net, r);
        r.cc0[id] = c.zero;
        r.cc1[id] = c.one;
    }

    // Observability flows from outputs back to inputs: reverse topological
    // order. When a gate is visited, all gates reading it have been visited,
    // so its CO is final. A net with several readers (a fanout stem) takes the
    // cheapest branch - one observable path is enough.
    for (NetId id : netlist.outputs()) {
        r.co[id] = 0;
    }
    const std::vector<NetId>& order = netlist.topologicalOrder();
    for (auto it = order.rbegin(); it != order.rend(); ++it) {
        const Net& gate = netlist.net(*it);
        if (gate.type == GateType::Input || r.co[*it] == kInfiniteCost) {
            continue;
        }
        for (std::size_t k = 0; k < gate.fanin.size(); ++k) {
            const ScoapCost throughGate = addCost(addCost(r.co[*it], sideInputCost(gate, k, r)), 1);
            ScoapCost& inputCo = r.co[gate.fanin[k]];
            inputCo = std::min(inputCo, throughGate);
        }
    }
    return r;
}

}  // namespace trojanscope
