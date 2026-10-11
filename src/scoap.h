// scoap.h - SCOAP testability measures (Goldstein, 1979).
//
//   CC0(n) / CC1(n): combinational controllability - roughly, how many signal
//                    assignments it takes to force net n to 0 / 1 from the inputs.
//   CO(n):           combinational observability - how many assignments it
//                    takes to make a change on n visible at some output.
// Higher numbers mean harder. Inputs have CC0 = CC1 = 1 and outputs have CO = 0.
//
// Stealthy trojan triggers tend to need very specific assignments (high CC of
// their rare value) and are often buried away from outputs (high CO).
#ifndef TROJANSCOPE_SCOAP_H
#define TROJANSCOPE_SCOAP_H

#include <cstdint>
#include <limits>
#include <vector>

#include "netlist.h"

namespace trojanscope {

// SCOAP numbers are sums along paths and can grow exponentially with
// reconvergent fanout, so they use 64-bit integers that saturate at "infinity"
// instead of silently wrapping around. A net with no path to any output gets
// CO = kInfiniteCost (unobservable).
using ScoapCost = std::uint64_t;
constexpr ScoapCost kInfiniteCost = std::numeric_limits<ScoapCost>::max();

// a + b, clamped to kInfiniteCost.
ScoapCost addCost(ScoapCost a, ScoapCost b);

struct ScoapResult {
    std::vector<ScoapCost> cc0;  // indexed by NetId
    std::vector<ScoapCost> cc1;
    std::vector<ScoapCost> co;
};

ScoapResult computeScoap(const Netlist& netlist);

}  // namespace trojanscope

#endif  // TROJANSCOPE_SCOAP_H
