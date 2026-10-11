// bit_utils.h - portable popcount / count-trailing-zeros for 64-bit words.
//
// C++20 has std::popcount and std::countr_zero, but this project targets C++17.
#ifndef TROJANSCOPE_BIT_UTILS_H
#define TROJANSCOPE_BIT_UTILS_H

#include <cstdint>

namespace trojanscope {

// Number of 1 bits in x. In the simulator this counts, in one step, how many of
// the 64 vectors in a word drove a net to 1.
//
// With the POPCNT instruction enabled (e.g. -march=native) the builtin is one
// instruction. Without it, plain x86-64 GCC turns the builtin into a library
// call, which measured clearly slower than this inline SWAR ("SIMD within a
// register") version (100k-gate benchmark: 11.6-12.4 s vs 7.3-7.4 s). SWAR
// adds neighbouring bits in pairs, then nibbles, then bytes, and finally sums
// the 8 byte counts with one multiplication.
inline int popcount64(std::uint64_t x) {
#if (defined(__GNUC__) || defined(__clang__)) && (defined(__POPCNT__) || defined(__aarch64__))
    return __builtin_popcountll(x);
#else
    x = x - ((x >> 1) & 0x5555555555555555ULL);                            // 2-bit sums
    x = (x & 0x3333333333333333ULL) + ((x >> 2) & 0x3333333333333333ULL);  // 4-bit sums
    x = (x + (x >> 4)) & 0x0F0F0F0F0F0F0F0FULL;                            // 8-bit sums
    return static_cast<int>((x * 0x0101010101010101ULL) >> 56);            // add the 8 bytes
#endif
}

// Index of the lowest 1 bit. Precondition: x != 0. In the simulator it finds
// the first vector of a word in which a net took a given value.
inline int countTrailingZeros64(std::uint64_t x) {
#if defined(__GNUC__) || defined(__clang__)
    return __builtin_ctzll(x);
#else
    int count = 0;
    while ((x & 1) == 0) {
        x >>= 1;
        ++count;
    }
    return count;
#endif
}

}  // namespace trojanscope

#endif  // TROJANSCOPE_BIT_UTILS_H
