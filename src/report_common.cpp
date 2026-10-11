// report_common.cpp - small helpers shared by the console, JSON, DOT and HTML writers.
#include "report.h"

#include <algorithm>
#include <cstdio>

namespace trojanscope {

Suspicion classify(const AnalysisReport& report, NetId id) {
    const NetSuspicion& s = report.detection.nets[id];
    if (s.isInput) {
        return Suspicion::Input;
    }
    if (s.flagged) {
        return Suspicion::Flagged;
    }
    if (s.rarity < 10.0 * report.options.detection.threshold) {
        return Suspicion::Watch;
    }
    return Suspicion::Normal;
}

std::string displayType(const Netlist& netlist, NetId id) {
    const Net& net = netlist.net(id);
    if (net.isPseudoInput) {
        return "DFF";
    }
    return gateTypeName(net.type);
}

std::string gateExpression(const Netlist& netlist, NetId id) {
    const Net& net = netlist.net(id);
    if (net.type == GateType::Input) {
        return net.name + (net.isPseudoInput ? " (DFF output)" : " (input)");
    }
    std::string text = net.name + " = " + gateTypeName(net.type) + "(";
    for (std::size_t i = 0; i < net.fanin.size(); ++i) {
        text += (i ? ", " : "") + netlist.net(net.fanin[i]).name;
    }
    return text + ")";
}

std::string formatCost(ScoapCost cost) {
    if (cost == kInfiniteCost) {
        return "inf";
    }
    // Keep table columns narrow when SCOAP numbers explode on deep circuits.
    if (cost >= 10000000ULL) {
        char buffer[32];
        std::snprintf(buffer, sizeof buffer, "%.2e", static_cast<double>(cost));
        return buffer;
    }
    return std::to_string(cost);
}

std::string witnessText(const Netlist& netlist, const TriggerGroup& group) {
    std::string text;
    for (std::size_t i = 0; i < group.supportInputs.size(); ++i) {
        text += (i ? " " : "") + netlist.net(group.supportInputs[i]).name + "=" + (group.witness[i] ? "1" : "0");
    }
    return text;
}

std::string joinNames(const Netlist& netlist, const std::vector<NetId>& ids, std::size_t limit,
                      std::size_t totalCount) {
    std::string text;
    for (std::size_t i = 0; i < ids.size() && i < limit; ++i) {
        text += (i ? " " : "") + netlist.net(ids[i]).name;
    }
    const std::size_t shown = std::min(ids.size(), limit);
    if (totalCount > shown) {
        text += " (+" + std::to_string(totalCount - shown) + " more)";
    }
    return text;
}

std::vector<bool> payloadMask(const AnalysisReport& report) {
    std::vector<bool> mask(report.netlist->netCount(), false);
    for (const TriggerGroup& group : report.detection.groups) {
        if (group.payload) {
            mask[*group.payload] = true;
        }
    }
    return mask;
}

std::string countOf(std::size_t count, const std::string& noun) {
    return std::to_string(count) + " " + noun + (count == 1 ? "" : "s");
}

std::string baseName(const std::string& path) {
    const std::size_t slash = path.find_last_of("/\\");
    std::string name = slash == std::string::npos ? path : path.substr(slash + 1);
    const std::size_t dot = name.rfind('.');
    if (dot != std::string::npos && dot > 0) {
        name.erase(dot);
    }
    return name;
}

}  // namespace trojanscope
