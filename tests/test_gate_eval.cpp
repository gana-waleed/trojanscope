// test_gate_eval.cpp - gate truth tables, bit-parallel vs scalar gates, bit helpers, PRNG.
#include <array>

#include "bit_utils.h"
#include "gate_eval.h"
#include "random.h"
#include "test_framework.h"

using namespace trojanscope;

TEST(scalar_gates_match_truth_tables) {
    // Rows: inputs (0,0) (0,1) (1,0) (1,1).
    const struct {
        GateType type;
        std::array<bool, 4> expected;
    } tables[] = {
        {GateType::And, {false, false, false, true}},  {GateType::Nand, {true, true, true, false}},
        {GateType::Or, {false, true, true, true}},     {GateType::Nor, {true, false, false, false}},
        {GateType::Xor, {false, true, true, false}},   {GateType::Xnor, {true, false, false, true}},
    };
    for (const auto& table : tables) {
        for (int row = 0; row < 4; ++row) {
            const std::vector<bool> inputs = {(row & 2) != 0, (row & 1) != 0};
            CHECK_EQ(evaluateBit(table.type, inputs), table.expected[static_cast<std::size_t>(row)]);
        }
    }
    CHECK_EQ(evaluateBit(GateType::Not, {false}), true);
    CHECK_EQ(evaluateBit(GateType::Not, {true}), false);
    CHECK_EQ(evaluateBit(GateType::Buf, {true}), true);
    CHECK_EQ(evaluateBit(GateType::Xor, {true, true, true}), true);    // odd parity
    CHECK_EQ(evaluateBit(GateType::Xnor, {true, true, false}), true);  // even parity
    CHECK_EQ(evaluateBit(GateType::And, {true, true, true, false}), false);
    CHECK_EQ(evaluateBit(GateType::Nor, {false, false, false}), true);
    CHECK_THROWS_AS(evaluateBit(GateType::Input, {true}), std::invalid_argument);
}

TEST(word_gates_match_scalar_gates_for_every_input_combination) {
    // For each gate type and fan-in 1..5, put all 2^fanin input combinations
    // side by side in one word (bit k = combination k) and compare every bit.
    const GateType types[] = {GateType::And, GateType::Nand, GateType::Or, GateType::Nor,
                              GateType::Xor, GateType::Xnor, GateType::Not, GateType::Buf};
    bool allMatch = true;
    for (GateType type : types) {
        const std::size_t maxFanin = (type == GateType::Not || type == GateType::Buf) ? 1 : 5;
        for (std::size_t fanin = 1; fanin <= maxFanin; ++fanin) {
            std::vector<std::uint64_t> values(fanin, 0);
            std::vector<NetId> faninIds(fanin);
            const std::size_t combinations = std::size_t{1} << fanin;
            for (std::size_t i = 0; i < fanin; ++i) {
                faninIds[i] = i;
                for (std::size_t k = 0; k < combinations; ++k) {
                    if ((k >> i) & 1) {
                        values[i] |= std::uint64_t{1} << k;
                    }
                }
            }
            const std::uint64_t word = evaluateWord(type, faninIds.data(), fanin, values.data());
            for (std::size_t k = 0; k < combinations; ++k) {
                std::vector<bool> inputs(fanin);
                for (std::size_t i = 0; i < fanin; ++i) {
                    inputs[i] = ((k >> i) & 1) != 0;
                }
                const bool bit = ((word >> k) & 1) != 0;
                allMatch = allMatch && bit == evaluateBit(type, inputs);
            }
        }
    }
    CHECK(allMatch);
}

TEST(bit_helpers_count_and_locate_bits) {
    CHECK_EQ(popcount64(0), 0);
    CHECK_EQ(popcount64(~std::uint64_t{0}), 64);
    CHECK_EQ(popcount64(0xF0F0ULL), 8);
    CHECK_EQ(countTrailingZeros64(1), 0);
    CHECK_EQ(countTrailingZeros64(0x80ULL), 7);
    CHECK_EQ(countTrailingZeros64(std::uint64_t{1} << 63), 63);
}

TEST(prng_matches_published_reference_values) {
    // SplitMix64 seeded with 0: first output from the reference implementation.
    SplitMix64 splitmix(0);
    CHECK_EQ(splitmix.next(), 0xE220A8397B1DCDAFULL);
    // xoshiro256** from state {1, 2, 3, 4}: first outputs of the reference C code.
    Xoshiro256StarStar xoshiro(std::array<std::uint64_t, 4>{1, 2, 3, 4});
    CHECK_EQ(xoshiro.next(), 11520ULL);
    CHECK_EQ(xoshiro.next(), 0ULL);
    CHECK_EQ(xoshiro.next(), 1509978240ULL);
    CHECK_EQ(xoshiro.next(), 1215971899390074240ULL);
}

TEST(prng_is_reproducible_and_balanced) {
    Xoshiro256StarStar a(42);
    Xoshiro256StarStar b(42);
    Xoshiro256StarStar c(43);
    bool same = true;
    bool differs = false;
    for (int i = 0; i < 100; ++i) {
        const std::uint64_t x = a.next();
        same = same && x == b.next();
        differs = differs || x != c.next();
    }
    CHECK(same);
    CHECK(differs);
    // Over 10,000 words (640,000 bits) the fraction of ones must be close to 0.5.
    Xoshiro256StarStar rng(7);
    std::uint64_t ones = 0;
    const int words = 10000;
    for (int i = 0; i < words; ++i) {
        ones += static_cast<std::uint64_t>(popcount64(rng.next()));
    }
    CHECK_NEAR(static_cast<double>(ones) / (64.0 * words), 0.5, 0.005);
}
