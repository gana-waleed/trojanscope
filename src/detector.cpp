// detector.cpp - scoring, ranking, trigger grouping and payload identification.
#include "detector.h"

#include <algorithm>
#include <cmath>
#include <tuple>

namespace trojanscope {
namespace {

constexpr int kNoGroup = -1;

double logCost(ScoapCost cost) {
    return std::log2(1.0 + static_cast<double>(cost));
}

// Maps a SCOAP cost to [0, 1] relative to the hardest finite cost in this
// circuit. Logarithms are used because SCOAP values span many orders of
// magnitude; a linear scale would let one huge value squash all others to 0.
double normalisedLogCost(ScoapCost cost, double maxLogCost) {
    if (cost == kInfiniteCost) {
        return 1.0;  // unobservable or saturated: as hard as it gets
    }
    if (maxLogCost <= 0.0) {
        return 0.0;
    }
    return std::min(1.0, logCost(cost) / maxLogCost);
}

std::vector<NetSuspicion> scoreNets(const Netlist& netlist, const SimulationResult& sim,
                                    const ScoapResult& scoap, const DetectionSettings& settings) {
    const std::size_t n = netlist.netCount();
    std::vector<NetSuspicion> nets(n);
    double maxControl = 0.0;
    double maxObserve = 0.0;

    // Pass 1: rarity of every net and the normalisers for the SCOAP terms.
    for (NetId id = 0; id < n; ++id) {
        NetSuspicion& s = nets[id];
        s.isInput = netlist.net(id).type == GateType::Input;
        s.p1 = sim.probabilityOfOne(id);
        s.rareValue = s.p1 <= 0.5 ? 1 : 0;
        s.rarity = std::min(s.p1, 1.0 - s.p1);
        s.rareControllability = s.rareValue == 1 ? scoap.cc1[id] : scoap.cc0[id];
        if (s.isInput) {
            continue;  // inputs are driven from outside; they cannot hide a trigger
        }
        if (s.rareControllability != kInfiniteCost) {
            maxControl = std::max(maxControl, logCost(s.rareControllability));
        }
        if (scoap.co[id] != kInfiniteCost) {
            maxObserve = std::max(maxObserve, logCost(scoap.co[id]));
        }
    }

    // A net never seen at its rare value has measured rarity 0, but all we
    // really know is "rarer than 1 in N". Clamping to 1/N keeps the score finite
    // and honest about the resolution of the simulation.
    const double rarityFloor = 1.0 / static_cast<double>(sim.vectorCount);

    // Pass 2: combine rarity and testability into one score.
    for (NetId id = 0; id < n; ++id) {
        NetSuspicion& s = nets[id];
        if (s.isInput) {
            continue;
        }
        s.rarityBits = std::log2(0.5 / std::max(s.rarity, rarityFloor));
        s.controlTerm = normalisedLogCost(s.rareControllability, maxControl);
        s.observeTerm = normalisedLogCost(scoap.co[id], maxObserve);
        s.score = s.rarityBits *
                  (1.0 + settings.controlWeight * s.controlTerm + settings.observeWeight * s.observeTerm);
        s.flagged = s.rarity < settings.threshold;
    }
    return nets;
}

std::vector<NetId> rankNets(std::vector<NetSuspicion>& nets) {
    std::vector<NetId> ranking;
    for (NetId id = 0; id < nets.size(); ++id) {
        if (!nets[id].isInput) {
            ranking.push_back(id);
        }
    }
    // stable_sort keeps NetId order for exact ties, so output is deterministic.
    std::stable_sort(ranking.begin(), ranking.end(), [&nets](NetId a, NetId b) {
        if (nets[a].score != nets[b].score) {
            return nets[a].score > nets[b].score;
        }
        return nets[a].rarity < nets[b].rarity;
    });
    for (std::size_t i = 0; i < ranking.size(); ++i) {
        nets[ranking[i]].rank = i + 1;
    }
    return ranking;
}

// Connected components of the flagged nets, treating wires as undirected.
// Seeds are visited in ranking order, so region 0 contains the top suspect.
std::vector<std::vector<NetId>> findFlaggedRegions(const Netlist& netlist, const std::vector<NetSuspicion>& nets,
                                                   const std::vector<NetId>& ranking,
                                                   std::vector<int>& regionOf) {
    std::vector<std::vector<NetId>> regions;
    regionOf.assign(netlist.netCount(), kNoGroup);
    for (NetId seed : ranking) {
        if (!nets[seed].flagged || regionOf[seed] != kNoGroup) {
            continue;
        }
        const int regionIndex = static_cast<int>(regions.size());
        std::vector<NetId> region;
        std::vector<NetId> stack{seed};
        regionOf[seed] = regionIndex;
        while (!stack.empty()) {
            const NetId id = stack.back();
            stack.pop_back();
            region.push_back(id);
            const Net& net = netlist.net(id);
            auto visit = [&](NetId next) {
                if (nets[next].flagged && regionOf[next] == kNoGroup) {
                    regionOf[next] = regionIndex;
                    stack.push_back(next);
                }
            };
            for (NetId next : net.fanin) {
                visit(next);
            }
            for (NetId next : net.fanout) {
                visit(next);
            }
        }
        std::sort(region.begin(), region.end(), [&nets](NetId a, NetId b) { return nets[a].rank < nets[b].rank; });
        regions.push_back(std::move(region));
    }
    return regions;
}

// The trigger net is where the region ends: a member none of whose readers are
// in the region. If there are several, prefer the rarest, then the deepest.
NetId chooseTriggerNet(const Netlist& netlist, const std::vector<NetId>& members,
                       const std::vector<NetSuspicion>& nets, const std::vector<int>& regionOf, int region) {
    NetId best = members.front();
    bool haveSink = false;
    for (NetId id : members) {
        const Net& net = netlist.net(id);
        const bool isSink = std::none_of(net.fanout.begin(), net.fanout.end(),
                                         [&](NetId reader) { return regionOf[reader] == region; });
        if (!isSink) {
            continue;
        }
        const auto better = [&](NetId a, NetId b) {
            return std::make_tuple(nets[a].rarity, -netlist.net(a).level, nets[a].rank) <
                   std::make_tuple(nets[b].rarity, -netlist.net(b).level, nets[b].rank);
        };
        if (!haveSink || better(id, best)) {
            best = id;
            haveSink = true;
        }
    }
    return best;
}

// Gates outside the region that read a region member: the places where the
// rare trigger signal meets the rest of the circuit.
std::vector<NetId> findMergeGates(const Netlist& netlist, const std::vector<NetId>& members,
                                  const std::vector<int>& regionOf, int region) {
    std::vector<NetId> merges;
    for (NetId id : members) {
        for (NetId reader : netlist.net(id).fanout) {
            if (regionOf[reader] != region) {
                merges.push_back(reader);
            }
        }
    }
    std::sort(merges.begin(), merges.end());
    merges.erase(std::unique(merges.begin(), merges.end()), merges.end());
    return merges;
}

// Ranks merge gates by how much they look like a payload:
//   1. it also reads functional (non-region) signals, so the trigger can
//      corrupt real data there;
//   2. it can reach an output (finite CO), so the corruption has an effect;
//   3. XOR/XNOR first - flipping a bit with XOR is the textbook payload;
//   4. closer to an output (lower CO) first.
// Sorting is stable over NetId order, so the choice is deterministic.
void sortPayloadCandidates(const Netlist& netlist, std::vector<NetId>& merges, const std::vector<int>& regionOf,
                           int region, const ScoapResult& scoap) {
    const auto key = [&](NetId gate) {
        const Net& net = netlist.net(gate);
        const bool readsFunctionalSignal = std::any_of(net.fanin.begin(), net.fanin.end(),
                                                       [&](NetId in) { return regionOf[in] != region; });
        const bool observable = scoap.co[gate] != kInfiniteCost;
        const bool flipsBit = net.type == GateType::Xor || net.type == GateType::Xnor;
        // false sorts before true, hence the negations.
        return std::make_tuple(!readsFunctionalSignal, !observable, !flipsBit, scoap.co[gate]);
    };
    std::stable_sort(merges.begin(), merges.end(), [&](NetId a, NetId b) { return key(a) < key(b); });
}

// Inputs in the transitive fan-in cone of 'start', in declaration order.
std::vector<NetId> faninConeInputs(const Netlist& netlist, NetId start) {
    std::vector<bool> seen(netlist.netCount(), false);
    std::vector<NetId> stack{start};
    std::vector<NetId> inputs;
    seen[start] = true;
    while (!stack.empty()) {
        const NetId id = stack.back();
        stack.pop_back();
        const Net& net = netlist.net(id);
        if (net.type == GateType::Input) {
            inputs.push_back(id);
        }
        for (NetId source : net.fanin) {
            if (!seen[source]) {
                seen[source] = true;
                stack.push_back(source);
            }
        }
    }
    // Inputs receive increasing ids in declaration order, so sorting by id
    // restores the order the designer wrote them in.
    std::sort(inputs.begin(), inputs.end());
    return inputs;
}

// Outputs reachable from 'start' (forward cone). Counts all, lists the first few.
void collectReachableOutputs(const Netlist& netlist, NetId start, TriggerGroup& group) {
    std::vector<bool> seen(netlist.netCount(), false);
    std::vector<NetId> stack{start};
    std::vector<NetId> outputs;
    seen[start] = true;
    while (!stack.empty()) {
        const NetId id = stack.back();
        stack.pop_back();
        if (netlist.isOutput(id)) {
            outputs.push_back(id);
        }
        for (NetId reader : netlist.net(id).fanout) {
            if (!seen[reader]) {
                seen[reader] = true;
                stack.push_back(reader);
            }
        }
    }
    std::sort(outputs.begin(), outputs.end());
    group.affectedOutputCount = outputs.size();
    if (outputs.size() > kMaxListedOutputs) {
        outputs.resize(kMaxListedOutputs);
    }
    group.affectedOutputs = std::move(outputs);
}

// Fills support inputs and the activating vector for the detailed groups.
// All witness vectors are recovered in one replay of the random generator.
void attachWitnesses(const Netlist& netlist, const SimulationResult& sim, const std::vector<NetSuspicion>& nets,
                     std::vector<TriggerGroup>& groups) {
    std::vector<std::size_t> inputPosition(netlist.netCount(), 0);
    for (std::size_t i = 0; i < netlist.inputs().size(); ++i) {
        inputPosition[netlist.inputs()[i]] = i;
    }
    std::vector<std::uint64_t> vectorIndices;
    std::vector<TriggerGroup*> requesters;
    for (TriggerGroup& group : groups) {
        if (!group.detailed) {
            continue;
        }
        const NetSuspicion& trigger = nets[group.triggerNet];
        const std::uint64_t first = trigger.rareValue == 1 ? sim.firstOneVector[group.triggerNet]
                                                           : sim.firstZeroVector[group.triggerNet];
        if (first != kNeverSeen) {
            vectorIndices.push_back(first);
            requesters.push_back(&group);
        }
    }
    const std::vector<std::vector<bool>> vectors = recoverInputVectors(netlist, sim, vectorIndices);
    for (std::size_t r = 0; r < requesters.size(); ++r) {
        TriggerGroup& group = *requesters[r];
        group.hasWitness = true;
        for (NetId input : group.supportInputs) {
            group.witness.push_back(vectors[r][inputPosition[input]]);
        }
    }
}

}  // namespace

DetectionResult detectTriggers(const Netlist& netlist, const SimulationResult& simulation,
                               const ScoapResult& scoap, const DetectionSettings& settings) {
    DetectionResult result;
    result.nets = scoreNets(netlist, simulation, scoap, settings);
    result.ranking = rankNets(result.nets);
    for (const NetSuspicion& s : result.nets) {
        result.flaggedCount += s.flagged ? 1 : 0;
    }

    std::vector<int> regionOf;
    const std::vector<std::vector<NetId>> regions = findFlaggedRegions(netlist, result.nets, result.ranking, regionOf);
    for (std::size_t r = 0; r < regions.size(); ++r) {
        const int region = static_cast<int>(r);
        TriggerGroup group;
        group.members = regions[r];
        group.maxScore = result.nets[group.members.front()].score;
        group.triggerNet = chooseTriggerNet(netlist, group.members, result.nets, regionOf, region);
        group.detailed = r < settings.maxDetailedGroups;
        if (group.detailed) {
            group.supportInputs = faninConeInputs(netlist, group.triggerNet);
            group.mergeGates = findMergeGates(netlist, group.members, regionOf, region);
            sortPayloadCandidates(netlist, group.mergeGates, regionOf, region, scoap);
            if (!group.mergeGates.empty()) {
                group.payload = group.mergeGates.front();
            }
            collectReachableOutputs(netlist, group.payload ? *group.payload : group.triggerNet, group);
        }
        result.groups.push_back(std::move(group));
    }
    attachWitnesses(netlist, simulation, result.nets, result.groups);
    return result;
}

}  // namespace trojanscope
