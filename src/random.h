// random.h - small, fast, seedable pseudo-random number generators.
//
// Why not std::mt19937_64? It works, but xoshiro256** is faster, has a tiny
// state (32 bytes) and is the generator its authors recommend for simulation.
// Either way the important property is reproducibility: the same --seed gives
// the same vectors, so any result can be replayed and verified.
#ifndef TROJANSCOPE_RANDOM_H
#define TROJANSCOPE_RANDOM_H

#include <array>
#include <cstdint>

namespace trojanscope {

// SplitMix64 (Steele, Lea, Flood 2014). Used only to expand one 64-bit seed
// into the four state words of xoshiro256**, as its authors recommend; this
// guarantees a well-mixed, never-all-zero state even for seeds like 0 or 1.
class SplitMix64 {
public:
    explicit SplitMix64(std::uint64_t seed) : state_(seed) {}

    std::uint64_t next() {
        std::uint64_t z = (state_ += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }

private:
    std::uint64_t state_;
};

// xoshiro256** (Blackman & Vigna 2018). Every call returns 64 random bits,
// which is exactly one bit-parallel simulation word: 64 random values for one
// input across 64 test vectors.
class Xoshiro256StarStar {
public:
    explicit Xoshiro256StarStar(std::uint64_t seed) {
        SplitMix64 seeder(seed);
        for (std::uint64_t& word : state_) {
            word = seeder.next();
        }
    }

    // Raw state, used by the tests to compare against the published reference
    // output of the algorithm. The state must not be all zeros.
    explicit Xoshiro256StarStar(const std::array<std::uint64_t, 4>& state) : state_(state) {}

    std::uint64_t next() {
        const std::uint64_t result = rotateLeft(state_[1] * 5, 7) * 9;
        const std::uint64_t t = state_[1] << 17;
        state_[2] ^= state_[0];
        state_[3] ^= state_[1];
        state_[1] ^= state_[2];
        state_[0] ^= state_[3];
        state_[2] ^= t;
        state_[3] = rotateLeft(state_[3], 45);
        return result;
    }

private:
    static std::uint64_t rotateLeft(std::uint64_t x, int k) { return (x << k) | (x >> (64 - k)); }

    std::array<std::uint64_t, 4> state_{};
};

}  // namespace trojanscope

#endif  // TROJANSCOPE_RANDOM_H
