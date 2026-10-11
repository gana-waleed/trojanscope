// gate_eval.cpp - single-vector reference gate evaluation.
#include "gate_eval.h"

#include <algorithm>
#include <stdexcept>

namespace trojanscope {

bool evaluateBit(GateType type, const std::vector<bool>& inputs) {
    if (inputs.empty()) {
        throw std::invalid_argument("evaluateBit: gate has no inputs");
    }
    // Every supported gate is a symmetric function: its output depends only on
    // how many inputs are 1, not on which ones.
    const std::size_t ones = static_cast<std::size_t>(std::count(inputs.begin(), inputs.end(), true));
    const std::size_t total = inputs.size();
    switch (type) {
    case GateType::Buf:  return inputs[0];
    case GateType::Not:  return !inputs[0];
    case GateType::And:  return ones == total;
    case GateType::Nand: return ones != total;
    case GateType::Or:   return ones > 0;
    case GateType::Nor:  return ones == 0;
    case GateType::Xor:  return ones % 2 == 1;
    case GateType::Xnor: return ones % 2 == 0;
    case GateType::Input: break;
    }
    throw std::invalid_argument("evaluateBit: inputs have no gate function");
}

}  // namespace trojanscope
