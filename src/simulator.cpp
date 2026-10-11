// simulator.cpp - the bit-parallel simulation loops.
#include "simulator.h"

#include <algorithm>
#include <stdexcept>

#include "bit_utils.h"
#include "gate_eval.h"
#include "random.h"
#include "stopwatch.h"

namespace trojanscope {
namespace {

constexpr std::uint64_t kAllOnes = ~std::uint64_t{0};

// Which bits of word 'wordIndex' hold real vectors. The last word may be
// only partly used (e.g. 100 vectors = 64 + 36), and the last block may have
// whole words past the end. Gates like NOT still compute all 64 bits, so the
// unused bits hold garbage and must be masked out before counting.
std::uint64_t validBitsMask(std::uint64_t wordIndex, std::uint64_t vectorCount) {
    const std::uint64_t firstVector = wordIndex * 64;
    if (firstVector >= vectorCount) {
        return 0;
    }
    const std::uint64_t remaining = vectorCount - firstVector;
    return remaining >= 64 ? kAllOnes : ((std::uint64_t{1} << remaining) - 1);
}

SimulationResult makeEmptyResult(std::size_t netCount, SimulationMode mode, std::uint64_t vectorCount,
                                 std::uint64_t seed) {
    SimulationResult result;
    result.mode = mode;
    result.vectorCount = vectorCount;
    result.seed = seed;
    result.onesCount.assign(netCount, 0);
    result.firstOneVector.assign(netCount, kNeverSeen);
    result.firstZeroVector.assign(netCount, kNeverSeen);
    return result;
}

// Index of the first vector in the block whose (masked) bit is set, or
// kNeverSeen. 'bits' holds the masked words of one net for the block.
std::uint64_t firstSetVector(const std::uint64_t* bits, std::uint64_t firstWord) {
    for (std::size_t j = 0; j < kBlockWords; ++j) {
        if (bits[j] != 0) {
            return (firstWord + j) * 64 + static_cast<std::uint64_t>(countTrailingZeros64(bits[j]));
        }
    }
    return kNeverSeen;
}

// Adds one simulated block to the per-net statistics.
void accumulateBlock(const std::vector<std::uint64_t>& values, const std::uint64_t* validMask,
                     std::uint64_t firstWord, SimulationResult& result) {
    std::uint64_t ones[kBlockWords];
    std::uint64_t zeros[kBlockWords];
    for (NetId id = 0; id < result.onesCount.size(); ++id) {
        const std::uint64_t* words = &values[id * kBlockWords];
        std::uint64_t count = 0;
        for (std::size_t j = 0; j < kBlockWords; ++j) {
            ones[j] = words[j] & validMask[j];
            zeros[j] = ~words[j] & validMask[j];
            count += static_cast<std::uint64_t>(popcount64(ones[j]));
        }
        result.onesCount[id] += count;
        // Cheap, well-predicted test: after the first few blocks almost every
        // net has been seen at both values and the scans are skipped.
        if (result.firstOneVector[id] == kNeverSeen) {
            result.firstOneVector[id] = firstSetVector(ones, firstWord);
        }
        if (result.firstZeroVector[id] == kNeverSeen) {
            result.firstZeroVector[id] = firstSetVector(zeros, firstWord);
        }
    }
}

// One random word per input per word index, inputs in Netlist::inputs()
// order. recoverInputVectors replays exactly this order of generator calls.
void fillRandomInputs(const std::vector<NetId>& inputs, Xoshiro256StarStar& rng,
                      std::vector<std::uint64_t>& values) {
    for (std::size_t j = 0; j < kBlockWords; ++j) {
        for (NetId input : inputs) {
            values[input * kBlockWords + j] = rng.next();
        }
    }
}

// Runs the block loop shared by random and exhaustive simulation.
// 'fillInputs(firstWord, values)' writes the input words of the block that
// starts at word index firstWord.
template <typename FillInputs>
void runBlocks(const CompiledCircuit& circuit, SimulationResult& result, FillInputs fillInputs) {
    std::vector<std::uint64_t> values(circuit.netCount * kBlockWords, 0);
    const std::uint64_t wordCount = (result.vectorCount + 63) / 64;
    std::uint64_t mask[kBlockWords];
    Stopwatch timer;
    for (std::uint64_t firstWord = 0; firstWord < wordCount; firstWord += kBlockWords) {
        fillInputs(firstWord, values);
        propagate(circuit, values);
        for (std::size_t j = 0; j < kBlockWords; ++j) {
            mask[j] = validBitsMask(firstWord + j, result.vectorCount);
        }
        accumulateBlock(values, mask, firstWord, result);
    }
    result.elapsedSeconds = timer.seconds();
}

}  // namespace

CompiledCircuit compileCircuit(const Netlist& netlist) {
    CompiledCircuit circuit;
    circuit.netCount = netlist.netCount();
    circuit.inputs = netlist.inputs();
    circuit.faninBegin.push_back(0);
    for (NetId id : netlist.topologicalOrder()) {
        const Net& net = netlist.net(id);
        if (net.type == GateType::Input) {
            continue;
        }
        circuit.gates.push_back(id);
        circuit.gateTypes.push_back(net.type);
        circuit.faninNets.insert(circuit.faninNets.end(), net.fanin.begin(), net.fanin.end());
        circuit.faninBegin.push_back(circuit.faninNets.size());
    }
    return circuit;
}

void propagate(const CompiledCircuit& circuit, std::vector<std::uint64_t>& values) {
    const NetId* fanin = circuit.faninNets.data();
    std::uint64_t* words = values.data();
    for (std::size_t i = 0; i < circuit.gates.size(); ++i) {
        const std::size_t begin = circuit.faninBegin[i];
        const std::size_t count = circuit.faninBegin[i + 1] - begin;
        evaluateGateWords<kBlockWords>(circuit.gateTypes[i], fanin + begin, count, words,
                                       words + circuit.gates[i] * kBlockWords);
    }
}

SimulationResult simulateRandom(const Netlist& netlist, std::uint64_t vectorCount, std::uint64_t seed) {
    if (vectorCount == 0) {
        throw std::invalid_argument("vector count must be at least 1");
    }
    const CompiledCircuit circuit = compileCircuit(netlist);
    SimulationResult result = makeEmptyResult(netlist.netCount(), SimulationMode::Random, vectorCount, seed);
    Xoshiro256StarStar rng(seed);
    // Blocks are filled word by word, so the generator is called in the same
    // order as if one word were simulated at a time. Words past the end of the
    // last block are generated too, but they come after every used word and
    // are masked out, so they change nothing.
    runBlocks(circuit, result, [&](std::uint64_t, std::vector<std::uint64_t>& values) {
        fillRandomInputs(circuit.inputs, rng, values);
    });
    return result;
}

std::uint64_t exhaustiveInputWord(std::size_t inputIndex, std::uint64_t wordIndex) {
    // Inputs 0..5 change inside a word. Bit k of kLowInputPatterns[i] equals
    // bit i of k, so the 64 vectors of every word count up from 0 to 63.
    static constexpr std::uint64_t kLowInputPatterns[6] = {
        0xAAAAAAAAAAAAAAAAULL,  // input 0: 0101... (alternates every vector)
        0xCCCCCCCCCCCCCCCCULL,  // input 1: 0011...
        0xF0F0F0F0F0F0F0F0ULL,  // input 2: 4 zeros, 4 ones, ...
        0xFF00FF00FF00FF00ULL,  // input 3
        0xFFFF0000FFFF0000ULL,  // input 4
        0xFFFFFFFF00000000ULL,  // input 5
    };
    if (inputIndex < 6) {
        return kLowInputPatterns[inputIndex];
    }
    // Inputs 6 and up are constant within a word and follow the word index.
    return ((wordIndex >> (inputIndex - 6)) & 1) ? kAllOnes : 0;
}

SimulationResult simulateExhaustive(const Netlist& netlist) {
    const std::size_t inputCount = netlist.inputs().size();
    if (inputCount > kMaxExhaustiveInputs) {
        throw std::invalid_argument("exhaustive simulation supports at most " +
                                    std::to_string(kMaxExhaustiveInputs) + " inputs, circuit has " +
                                    std::to_string(inputCount));
    }
    const std::uint64_t vectorCount = std::uint64_t{1} << inputCount;
    const CompiledCircuit circuit = compileCircuit(netlist);
    SimulationResult result = makeEmptyResult(netlist.netCount(), SimulationMode::Exhaustive, vectorCount, 0);
    runBlocks(circuit, result, [&](std::uint64_t firstWord, std::vector<std::uint64_t>& values) {
        for (std::size_t j = 0; j < kBlockWords; ++j) {
            for (std::size_t i = 0; i < circuit.inputs.size(); ++i) {
                values[circuit.inputs[i] * kBlockWords + j] = exhaustiveInputWord(i, firstWord + j);
            }
        }
    });
    return result;
}

std::vector<std::vector<bool>> recoverInputVectors(const Netlist& netlist, const SimulationResult& result,
                                                   const std::vector<std::uint64_t>& vectorIndices) {
    const std::size_t inputCount = netlist.inputs().size();
    std::vector<std::vector<bool>> recovered(vectorIndices.size(), std::vector<bool>(inputCount, false));
    if (vectorIndices.empty()) {
        return recovered;
    }
    for (std::uint64_t index : vectorIndices) {
        if (index >= result.vectorCount) {
            throw std::out_of_range("recoverInputVectors: vector index beyond the simulated range");
        }
    }
    if (result.mode == SimulationMode::Exhaustive) {
        // Vector v assigns bit i of v to input i (see exhaustiveInputWord).
        for (std::size_t r = 0; r < vectorIndices.size(); ++r) {
            for (std::size_t i = 0; i < inputCount; ++i) {
                recovered[r][i] = ((vectorIndices[r] >> i) & 1) != 0;
            }
        }
        return recovered;
    }
    // Random mode: regenerate the same stream of words, word by word, and
    // read out the bits of the requested vectors.
    const std::uint64_t lastWord = *std::max_element(vectorIndices.begin(), vectorIndices.end()) / 64;
    Xoshiro256StarStar rng(result.seed);
    std::vector<std::uint64_t> words(inputCount);
    for (std::uint64_t word = 0; word <= lastWord; ++word) {
        for (std::uint64_t& w : words) {
            w = rng.next();
        }
        for (std::size_t r = 0; r < vectorIndices.size(); ++r) {
            if (vectorIndices[r] / 64 != word) {
                continue;
            }
            const std::uint64_t bit = vectorIndices[r] % 64;
            for (std::size_t i = 0; i < inputCount; ++i) {
                recovered[r][i] = ((words[i] >> bit) & 1) != 0;
            }
        }
    }
    return recovered;
}

}  // namespace trojanscope
