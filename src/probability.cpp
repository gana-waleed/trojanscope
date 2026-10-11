// probability.cpp - signal probability propagation in topological order.
#include "probability.h"

#include <stdexcept>

namespace trojanscope {

double gateProbability(GateType type, const std::vector<double>& p) {
    if (p.empty()) {
        throw std::invalid_argument("gateProbability: gate has no inputs");
    }
    // AND is 1 only if every input is 1: multiply the probabilities.
    double allOnes = 1.0;
    // OR is 0 only if every input is 0: multiply the complements.
    double allZeros = 1.0;
    // XOR: for independent inputs, (1 - 2 P(xor = 1)) = product of (1 - 2 p_i).
    // It follows from writing each bit as +1/-1, where XOR becomes a product.
    double parityBias = 1.0;
    for (double pi : p) {
        allOnes *= pi;
        allZeros *= 1.0 - pi;
        parityBias *= 1.0 - 2.0 * pi;
    }
    const double xorOne = (1.0 - parityBias) / 2.0;
    switch (type) {
    case GateType::Buf:  return p[0];
    case GateType::Not:  return 1.0 - p[0];
    case GateType::And:  return allOnes;
    case GateType::Nand: return 1.0 - allOnes;
    case GateType::Or:   return 1.0 - allZeros;
    case GateType::Nor:  return allZeros;
    case GateType::Xor:  return xorOne;
    case GateType::Xnor: return 1.0 - xorOne;
    case GateType::Input: break;
    }
    throw std::invalid_argument("gateProbability: inputs have no gate function");
}

std::vector<double> analyticalProbabilities(const Netlist& netlist) {
    std::vector<double> probability(netlist.netCount(), 0.5);
    std::vector<double> inputs;
    // Topological order guarantees every fanin is computed before it is used.
    for (NetId id : netlist.topologicalOrder()) {
        const Net& net = netlist.net(id);
        if (net.type == GateType::Input) {
            continue;
        }
        inputs.clear();
        for (NetId source : net.fanin) {
            inputs.push_back(probability[source]);
        }
        probability[id] = gateProbability(net.type, inputs);
    }
    return probability;
}

}  // namespace trojanscope
