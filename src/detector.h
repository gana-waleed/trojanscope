// detector.h - turns simulation and SCOAP numbers into trojan-trigger suspects.
//
// 1. Rarity: rarity = min(P1, P0) from simulation. A net with rarity below the
//    threshold (default 0.01) is "flagged": under random stimulus it takes one
//    of its values in fewer than 1 vector out of 100 - the typical signature
//    of a trigger that must stay quiet during normal operation and testing.
//
// 2. Score (for ranking only; flagging uses rarity alone):
//       rarityBits  = log2(0.5 / max(rarity, 1/N))         N = simulated vectors
//       controlTerm = log2(1 + CC_rare) / max over gates    CC_rare = CC1 if the
//                                                           rare value is 1, else CC0
//       observeTerm = log2(1 + CO) / max over gates         (1.0 if unobservable)
//       score       = rarityBits * (1 + 0.5*controlTerm + 0.5*observeTerm)
//    rarityBits is 0 for a perfectly balanced net and grows by 1 every time
//    the rare value becomes twice as rare. The SCOAP multiplier lies in [1, 2]:
//    structure can at most double the evidence from simulation, never create
//    suspicion on its own (deep but balanced logic is normal, not a trojan).
//
// 3. Trigger groups: flagged nets that touch each other in the graph form one
//    candidate trigger region. For each region we report the trigger net (its
//    most downstream, rarest member), the inputs that drive it, a concrete
//    input vector that activates it, and the likely payload: the first
//    non-rare gate the region feeds, i.e. where the trigger merges into
//    normal functional logic.
#ifndef TROJANSCOPE_DETECTOR_H
#define TROJANSCOPE_DETECTOR_H

#include <cstddef>
#include <optional>
#include <vector>

#include "netlist.h"
#include "scoap.h"
#include "simulator.h"

namespace trojanscope {

struct DetectionSettings {
    double threshold = 0.01;
    double controlWeight = 0.5;
    double observeWeight = 0.5;
    // Fan-in cone and witness extraction cost O(netlist) per group, so only the
    // most suspicious groups get the full treatment on very large circuits.
    std::size_t maxDetailedGroups = 20;
};

struct NetSuspicion {
    bool isInput = false;
    double p1 = 0.5;               // simulated P(net = 1)
    double rarity = 0.5;           // min(P1, P0)
    int rareValue = 1;             // the value the net rarely takes
    ScoapCost rareControllability = 1;  // CC0 or CC1 of the rare value
    double rarityBits = 0.0;
    double controlTerm = 0.0;
    double observeTerm = 0.0;
    double score = 0.0;
    bool flagged = false;
    std::size_t rank = 0;          // 1 = most suspicious; 0 for inputs (not ranked)
};

// Upper bound on outputs listed per group (the total is always counted).
constexpr std::size_t kMaxListedOutputs = 25;

struct TriggerGroup {
    std::vector<NetId> members;          // most suspicious first
    NetId triggerNet = 0;                // downstream end of the region
    double maxScore = 0.0;
    bool detailed = false;               // false: only members/trigger computed
    std::vector<NetId> supportInputs;    // inputs in the trigger net's fan-in cone
    bool hasWitness = false;             // the rare value was seen at least once
    std::vector<bool> witness;           // activating values, parallel to supportInputs
    std::vector<NetId> mergeGates;       // non-rare gates fed by the region
    std::optional<NetId> payload;        // best-ranked merge gate
    std::vector<NetId> affectedOutputs;  // outputs reachable from payload (or trigger)
    std::size_t affectedOutputCount = 0;
};

struct DetectionResult {
    std::vector<NetSuspicion> nets;      // indexed by NetId
    std::vector<NetId> ranking;          // gate nets, most suspicious first
    std::vector<TriggerGroup> groups;    // most suspicious group first
    std::size_t flaggedCount = 0;
};

DetectionResult detectTriggers(const Netlist& netlist, const SimulationResult& simulation,
                               const ScoapResult& scoap, const DetectionSettings& settings);

}  // namespace trojanscope

#endif  // TROJANSCOPE_DETECTOR_H
