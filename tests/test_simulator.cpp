// test_simulator.cpp - bit-parallel simulation checked against a scalar truth table.
#include "bench_parser.h"
#include "simulator.h"
#include "test_framework.h"
#include "test_helpers.h"

using namespace trojanscope;

namespace {

// Simulates all 2^n patterns two ways - bit-parallel blocks (exhaustive
// packing, kBlockWords words per net) and one pattern at a time with
// evaluateBit - and checks that every net agrees in every pattern.
bool bitParallelMatchesTruthTable(const Netlist& netlist) {
    const CompiledCircuit circuit = compileCircuit(netlist);
    const std::size_t inputCount = netlist.inputs().size();
    const std::uint64_t patterns = std::uint64_t{1} << inputCount;
    const std::uint64_t words = (patterns + 63) / 64;
    std::vector<std::uint64_t> values(netlist.netCount() * kBlockWords, 0);
    for (std::uint64_t firstWord = 0; firstWord < words; firstWord += kBlockWords) {
        for (std::size_t j = 0; j < kBlockWords; ++j) {
            for (std::size_t i = 0; i < inputCount; ++i) {
                values[circuit.inputs[i] * kBlockWords + j] = exhaustiveInputWord(i, firstWord + j);
            }
        }
        propagate(circuit, values);
        for (std::size_t j = 0; j < kBlockWords; ++j) {
            for (std::uint64_t bit = 0; bit < 64; ++bit) {
                const std::uint64_t pattern = (firstWord + j) * 64 + bit;
                if (pattern >= patterns) {
                    break;
                }
                const std::vector<bool> expected = simulateScalar(netlist, patternInputs(netlist, pattern));
                for (NetId id = 0; id < netlist.netCount(); ++id) {
                    const bool simulated = ((values[id * kBlockWords + j] >> bit) & 1) != 0;
                    if (simulated != expected[id]) {
                        return false;
                    }
                }
            }
        }
    }
    return true;
}

// Reads output bits {msb ... lsb} of a scalar simulation as a number.
unsigned readNumber(const Netlist& netlist, const std::vector<bool>& value, const std::vector<std::string>& bitsLsbFirst) {
    unsigned number = 0;
    for (std::size_t i = 0; i < bitsLsbFirst.size(); ++i) {
        number |= (value[netId(netlist, bitsLsbFirst[i])] ? 1u : 0u) << i;
    }
    return number;
}

}  // namespace

TEST(exhaustive_input_words_enumerate_patterns_in_order) {
    bool ok = true;
    for (std::size_t input = 0; input < 12; ++input) {
        for (std::uint64_t word = 0; word < 64; ++word) {
            const std::uint64_t w = exhaustiveInputWord(input, word);
            for (std::uint64_t bit = 0; bit < 64; ++bit) {
                const std::uint64_t pattern = word * 64 + bit;
                ok = ok && (((w >> bit) & 1) == ((pattern >> input) & 1));
            }
        }
    }
    CHECK(ok);
}

TEST(bit_parallel_simulation_equals_truth_table_on_c17) {
    CHECK(bitParallelMatchesTruthTable(parseBenchFile(samplePath("c17.bench"))));
}

TEST(bit_parallel_simulation_equals_truth_table_on_adder4) {
    CHECK(bitParallelMatchesTruthTable(parseBenchFile(samplePath("adder4.bench"))));
    CHECK(bitParallelMatchesTruthTable(parseBenchFile(samplePath("adder4_trojan.bench"))));
    CHECK(bitParallelMatchesTruthTable(parseBenchFile(samplePath("s27.bench"))));
}

TEST(adder4_sample_really_adds) {
    const Netlist netlist = parseBenchFile(samplePath("adder4.bench"));
    bool allCorrect = true;
    for (unsigned a = 0; a < 16; ++a) {
        for (unsigned b = 0; b < 16; ++b) {
            for (unsigned cin = 0; cin < 2; ++cin) {
                // Input order in the file: a0..a3, b0..b3, cin.
                const std::uint64_t pattern = a | (b << 4) | (cin << 8);
                const std::vector<bool> value = simulateScalar(netlist, patternInputs(netlist, pattern));
                const unsigned sum = readNumber(netlist, value, {"s0", "s1", "s2", "s3", "cout"});
                allCorrect = allCorrect && sum == a + b + cin;
            }
        }
    }
    CHECK(allCorrect);
}

TEST(trojan_adder_is_wrong_only_for_five_plus_ten) {
    const Netlist netlist = parseBenchFile(samplePath("adder4_trojan.bench"));
    int wrong = 0;
    bool onlyTriggerPattern = true;
    for (unsigned a = 0; a < 16; ++a) {
        for (unsigned b = 0; b < 16; ++b) {
            for (unsigned cin = 0; cin < 2; ++cin) {
                const std::uint64_t pattern = a | (b << 4) | (cin << 8);
                const std::vector<bool> value = simulateScalar(netlist, patternInputs(netlist, pattern));
                const unsigned sum = readNumber(netlist, value, {"s0", "s1", "s2", "s3", "cout"});
                if (sum != a + b + cin) {
                    ++wrong;
                    onlyTriggerPattern = onlyTriggerPattern && a == 5 && b == 10;
                }
            }
        }
    }
    CHECK_EQ(wrong, 2);  // 5 + 10 with cin = 0 and with cin = 1
    CHECK(onlyTriggerPattern);
}

TEST(exhaustive_simulation_counts_match_truth_table) {
    const Netlist netlist = parseBenchFile(samplePath("c17.bench"));
    const SimulationResult result = simulateExhaustive(netlist);
    CHECK_EQ(result.vectorCount, 32ULL);
    std::vector<std::uint64_t> expectedOnes(netlist.netCount(), 0);
    for (std::uint64_t pattern = 0; pattern < 32; ++pattern) {
        const std::vector<bool> value = simulateScalar(netlist, patternInputs(netlist, pattern));
        for (NetId id = 0; id < netlist.netCount(); ++id) {
            expectedOnes[id] += value[id] ? 1 : 0;
        }
    }
    bool same = true;
    for (NetId id = 0; id < netlist.netCount(); ++id) {
        same = same && result.onesCount[id] == expectedOnes[id];
    }
    CHECK(same);
}

TEST(monte_carlo_probabilities_converge_to_exact_values) {
    // With 1,000,000 vectors the standard error of an estimate is at most
    // sqrt(0.25 / 1e6) = 0.0005, so 0.005 is a 10-sigma bound: a failure means
    // a real bug, not bad luck.
    for (const char* file : {"c17.bench", "adder4.bench", "adder4_trojan.bench"}) {
        const Netlist netlist = parseBenchFile(samplePath(file));
        const SimulationResult exact = simulateExhaustive(netlist);
        const SimulationResult random = simulateRandom(netlist, 1000000, 12345);
        double worst = 0.0;
        for (NetId id = 0; id < netlist.netCount(); ++id) {
            worst = std::max(worst, std::fabs(exact.probabilityOfOne(id) - random.probabilityOfOne(id)));
        }
        CHECK(worst < 0.005);
    }
}

TEST(partial_last_word_is_masked) {
    // 100 vectors = one full word + 36 bits. 'one' is always 1 and 'zero' is
    // always 0, so any garbage from the 28 unused bits would show up here.
    const Netlist netlist = parseBenchString(
        "INPUT(a)\nOUTPUT(one)\nOUTPUT(zero)\nna = NOT(a)\none = OR(a, na)\nzero = AND(a, na)\n");
    const SimulationResult result = simulateRandom(netlist, 100, 1);
    CHECK_EQ(result.onesCount[netId(netlist, "one")], 100ULL);
    CHECK_EQ(result.onesCount[netId(netlist, "zero")], 0ULL);
    CHECK(result.firstZeroVector[netId(netlist, "one")] == kNeverSeen);
    CHECK(result.firstOneVector[netId(netlist, "zero")] == kNeverSeen);
    CHECK_EQ(result.onesCount[netId(netlist, "a")] + result.onesCount[netId(netlist, "na")], 100ULL);
}

TEST(random_simulation_is_reproducible_from_the_seed) {
    const Netlist netlist = parseBenchFile(samplePath("adder4_trojan.bench"));
    const SimulationResult first = simulateRandom(netlist, 50000, 99);
    const SimulationResult again = simulateRandom(netlist, 50000, 99);
    const SimulationResult other = simulateRandom(netlist, 50000, 100);
    CHECK(first.onesCount == again.onesCount);
    CHECK(first.firstOneVector == again.firstOneVector);
    CHECK(first.onesCount != other.onesCount);
    CHECK_THROWS_AS(simulateRandom(netlist, 0, 1), std::invalid_argument);
}

TEST(recovered_input_vectors_reproduce_the_simulated_values) {
    // For the trojan trigger n27, take the first vector in which simulation saw
    // it at 1, rebuild that input vector by replaying the generator, and check
    // with the scalar simulator that it really fires the trigger.
    const Netlist netlist = parseBenchFile(samplePath("adder4_trojan.bench"));
    const NetId trigger = netId(netlist, "n27");
    for (std::uint64_t seed : {1ULL, 2ULL, 2024ULL}) {
        const SimulationResult result = simulateRandom(netlist, 200000, seed);
        REQUIRE(result.firstOneVector[trigger] != kNeverSeen);
        const auto vectors = recoverInputVectors(netlist, result, {result.firstOneVector[trigger]});
        REQUIRE(vectors.size() == 1u);
        CHECK(simulateScalar(netlist, vectors[0])[trigger]);
    }
    // Exhaustive mode: vector v is simply the binary number v.
    const SimulationResult exact = simulateExhaustive(netlist);
    const auto vectors = recoverInputVectors(netlist, exact, {exact.firstOneVector[trigger]});
    CHECK(simulateScalar(netlist, vectors[0])[trigger]);
    CHECK_EQ(exact.firstOneVector[trigger], 0xA5ULL);  // a = 0101, b = 1010, cin = 0
}

TEST(exhaustive_simulation_rejects_too_many_inputs) {
    std::string text;
    for (int i = 0; i < 25; ++i) {
        text += "INPUT(i" + std::to_string(i) + ")\n";
    }
    text += "OUTPUT(y)\ny = AND(i0, i24)\n";
    const Netlist netlist = parseBenchString(text);
    CHECK_THROWS_AS(simulateExhaustive(netlist), std::invalid_argument);
}
