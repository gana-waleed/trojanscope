// gate_eval.h - Boolean gate functions, in a bit-parallel form for simulation
// and a one-vector reference form for testing.
#ifndef TROJANSCOPE_GATE_EVAL_H
#define TROJANSCOPE_GATE_EVAL_H

#include <cstddef>
#include <cstdint>
#include <vector>

#include "netlist.h"

namespace trojanscope {

// True for NOT, NAND, NOR and XNOR: the gate is "combine, then invert".
inline bool isInverting(GateType type) {
    return type == GateType::Not || type == GateType::Nand || type == GateType::Nor || type == GateType::Xnor;
}

// Bit-parallel evaluation. Bit k of a 64-bit word belongs to test vector k, so
// one bitwise instruction evaluates a gate for 64 vectors at once. Each net
// owns Width consecutive words: word j of net n is values[n * Width + j].
//
// Every supported gate is "combine the inputs with AND, OR or XOR, then
// optionally invert" (BUF/NOT combine a single input), which keeps this to
// one loop structure. Width is a compile-time constant, so the compiler can
// fully unroll the inner loops. Defined in the header because it runs in the
// simulator's innermost loop and must be inlinable.
template <std::size_t Width>
inline void evaluateGateWords(GateType type, const NetId* fanin, std::size_t faninCount,
                              const std::uint64_t* values, std::uint64_t* out) {
    std::uint64_t acc[Width];
    const std::uint64_t* first = values + fanin[0] * Width;
    for (std::size_t j = 0; j < Width; ++j) {
        acc[j] = first[j];
    }
    for (std::size_t i = 1; i < faninCount; ++i) {
        const std::uint64_t* in = values + fanin[i] * Width;
        switch (type) {
        case GateType::And:
        case GateType::Nand:
            for (std::size_t j = 0; j < Width; ++j) acc[j] &= in[j];
            break;
        case GateType::Or:
        case GateType::Nor:
            for (std::size_t j = 0; j < Width; ++j) acc[j] |= in[j];
            break;
        case GateType::Xor:
        case GateType::Xnor:
            for (std::size_t j = 0; j < Width; ++j) acc[j] ^= in[j];
            break;
        case GateType::Buf:
        case GateType::Not:
        case GateType::Input:
            break;  // single-input gates never get here
        }
    }
    const std::uint64_t flip = isInverting(type) ? ~std::uint64_t{0} : 0;
    for (std::size_t j = 0; j < Width; ++j) {
        out[j] = acc[j] ^ flip;  // x ^ 111...1 == ~x, x ^ 0 == x
    }
}

// Convenience form for a single word per net (Width = 1).
inline std::uint64_t evaluateWord(GateType type, const NetId* fanin, std::size_t faninCount,
                                  const std::uint64_t* values) {
    std::uint64_t out = 0;
    evaluateGateWords<1>(type, fanin, faninCount, values, &out);
    return out;
}

// Reference evaluation of one vector. It is deliberately written in a
// different style (counting ones) from evaluateGateWords, so the tests compare
// two independent implementations instead of one implementation with itself.
bool evaluateBit(GateType type, const std::vector<bool>& inputs);

}  // namespace trojanscope

#endif  // TROJANSCOPE_GATE_EVAL_H
