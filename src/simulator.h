// simulator.h - bit-parallel logic simulation (random Monte Carlo and exhaustive).
//
// Bit k of a 64-bit word is a net's value in test vector k, so one bitwise
// operation simulates 64 vectors. Each pass over the circuit simulates a block
// of kBlockWords words per net (8 x 64 = 512 vectors), and the per-net count
// of 1s gives a direct estimate of P(net = 1).
#ifndef TROJANSCOPE_SIMULATOR_H
#define TROJANSCOPE_SIMULATOR_H

#include <cstddef>
#include <cstdint>
#include <limits>
#include <vector>

#include "netlist.h"

namespace trojanscope {

// The netlist flattened into contiguous arrays ("compressed sparse row" fanin
// lists). The simulator walks it millions of times, and touching a few dense
// arrays in order is far more cache-friendly than chasing Net objects.
struct CompiledCircuit {
    std::size_t netCount = 0;
    std::vector<NetId> inputs;              // same order as Netlist::inputs()
    std::vector<NetId> gates;               // non-input nets, topological order
    std::vector<GateType> gateTypes;        // gateTypes[i] belongs to gates[i]
    std::vector<std::size_t> faninBegin;    // fanins of gates[i] are
    std::vector<NetId> faninNets;           //   faninNets[faninBegin[i] .. faninBegin[i+1])
};

CompiledCircuit compileCircuit(const Netlist& netlist);

// Words simulated per net in one pass. With one word per pass a large circuit
// is memory-bound: each fanin lookup pulls a 64-byte cache line from memory
// to use only 8 bytes of it. 8 words are 64 bytes, the size of a cache line,
// so one lookup now serves 512 vectors. Simulation time measured on the
// generated 100,017-gate benchmark circuit, 1M vectors (cloud VM, -O2, two runs
// each): 1 word 21-22 s, 4 words 8.7-9.1 s, 8 words 7.3-7.4 s, 16 words 8.9-10.2 s.
constexpr std::size_t kBlockWords = 8;

// Evaluates every gate once for one block. 'values' holds kBlockWords words
// per net (word j of net n at values[n * kBlockWords + j]); the input words
// must already be filled in. Gates are processed in topological order, so each
// gate reads fanin words that are already final.
void propagate(const CompiledCircuit& circuit, std::vector<std::uint64_t>& values);

enum class SimulationMode { Random, Exhaustive };

// Marks "this net never took that value" in firstOneVector / firstZeroVector.
constexpr std::uint64_t kNeverSeen = std::numeric_limits<std::uint64_t>::max();

// The largest input count for which --exhaustive is allowed (2^24 = 16.7M vectors).
constexpr std::size_t kMaxExhaustiveInputs = 24;

struct SimulationResult {
    SimulationMode mode = SimulationMode::Random;
    std::uint64_t vectorCount = 0;
    std::uint64_t seed = 0;
    std::vector<std::uint64_t> onesCount;        // per net: vectors in which it was 1
    // Index of the first vector in which the net was 1 (or 0); kNeverSeen if
    // never. Lets the tool show a concrete input that activates a rare net.
    std::vector<std::uint64_t> firstOneVector;
    std::vector<std::uint64_t> firstZeroVector;
    double elapsedSeconds = 0.0;                 // measured simulation loop time

    double probabilityOfOne(NetId id) const {
        return static_cast<double>(onesCount[id]) / static_cast<double>(vectorCount);
    }
};

// Monte Carlo: vectorCount uniformly random input vectors from xoshiro256**.
SimulationResult simulateRandom(const Netlist& netlist, std::uint64_t vectorCount, std::uint64_t seed);

// Every one of the 2^n input combinations, giving exact probabilities.
// Throws std::invalid_argument when n > kMaxExhaustiveInputs.
SimulationResult simulateExhaustive(const Netlist& netlist);

// Input word for exhaustive simulation: bit k of word w holds input 'inputIndex'
// for vector number v = 64 * w + k, i.e. bit 'inputIndex' of v.
std::uint64_t exhaustiveInputWord(std::size_t inputIndex, std::uint64_t wordIndex);

// Rebuilds the full input assignment (one bool per Netlist::inputs() entry)
// that the simulator used for each requested vector index. For random mode it
// replays the generator from the seed, so nothing has to be stored during the
// (performance-critical) simulation itself.
std::vector<std::vector<bool>> recoverInputVectors(const Netlist& netlist, const SimulationResult& result,
                                                   const std::vector<std::uint64_t>& vectorIndices);

}  // namespace trojanscope

#endif  // TROJANSCOPE_SIMULATOR_H
