// report_console.cpp - the human-readable summary printed to stdout.
#include <algorithm>

#include "report.h"
#include "text_format.h"

namespace trojanscope {
namespace {

constexpr std::size_t kMembersShown = 8;
constexpr std::size_t kInputsShown = 16;

std::string inputSummary(const Netlist& netlist) {
    std::string text = countOf(netlist.inputs().size(), "input");
    if (netlist.flipFlopCount() > 0) {
        text += " (" + std::to_string(netlist.flipFlopCount()) + " from DFFs, full-scan)";
    }
    return text;
}

std::string outputSummary(const Netlist& netlist) {
    std::string text = countOf(netlist.outputs().size(), "output");
    const std::size_t pseudo = netlist.outputs().size() - netlist.primaryOutputCount();
    if (pseudo > 0) {
        text += " (" + std::to_string(pseudo) + " to DFFs)";
    }
    return text;
}

void printSummary(std::ostream& out, const AnalysisReport& report, const ReportContext& context) {
    const Netlist& netlist = *report.netlist;
    const SimulationResult& sim = report.simulation;
    out << "TrojanScope " << kVersion << " - hardware-trojan trigger analysis\n\n";
    out << "Circuit     " << context.sourceName << "\n";
    out << "            " << inputSummary(netlist) << ", " << outputSummary(netlist) << ", "
        << countOf(netlist.gateCount(), "gate") << ", logic depth " << netlist.depth() << "\n";

    out << "Simulation  " << formatCount(sim.vectorCount);
    if (sim.mode == SimulationMode::Exhaustive) {
        out << " vectors (exhaustive: exact probabilities)";
    } else {
        out << " random vectors (seed " << sim.seed << ")";
    }
    out << " in " << formatDuration(report.timings.simulate) << " = "
        << formatRate(report.vectorsPerSecond()) << " vectors/s\n";
    out << "            nets never 0: " << report.netsNeverZero << ", never 1: " << report.netsNeverOne
        << ", unobservable: " << report.unobservableNets << "\n";
    if (netlist.gateCount() > 0) {
        out << "            analytical vs simulated P(1): max gap "
            << formatFixed(report.maxAnalyticalError, 4) << " at "
            << netlist.net(report.maxAnalyticalErrorNet).name
            << (report.maxAnalyticalError > 0.01 ? " (reconvergent fanout)" : "") << "\n";
    }
    const std::size_t flagged = report.detection.flaggedCount;
    const std::size_t groups = report.detection.groups.size();
    out << "Detection   rarity threshold " << report.options.detection.threshold << " -> "
        << countOf(flagged, "flagged net") << ", " << countOf(groups, "trigger group") << "\n\n";
}

void printRanking(std::ostream& out, const AnalysisReport& report, const ReportContext& context) {
    const Netlist& netlist = *report.netlist;
    const std::vector<NetId>& ranking = report.detection.ranking;
    const std::size_t rows = std::min(context.topCount, ranking.size());
    if (rows == 0) {
        out << "No gates to rank (the circuit only connects inputs to outputs).\n\n";
        return;
    }
    out << "Top " << rows << " suspicious nets (score = rarity bits x SCOAP multiplier)\n";
    TextTable table;
    using Align = TextTable::Align;
    table.addColumn("#", Align::Right);
    table.addColumn("net", Align::Left);
    table.addColumn("gate", Align::Left);
    table.addColumn("lvl", Align::Right);
    table.addColumn("P(1)", Align::Right);
    table.addColumn("rarity", Align::Right);
    table.addColumn("rare", Align::Right);
    table.addColumn("CC0", Align::Right);
    table.addColumn("CC1", Align::Right);
    table.addColumn("CO", Align::Right);
    table.addColumn("score", Align::Right);
    table.addColumn("flag", Align::Left);
    for (std::size_t i = 0; i < rows; ++i) {
        const NetId id = ranking[i];
        const NetSuspicion& s = report.detection.nets[id];
        table.addRow({std::to_string(i + 1), netlist.net(id).name, displayType(netlist, id),
                      std::to_string(netlist.net(id).level), formatFixed(s.p1, 6), formatFixed(s.rarity, 6),
                      std::to_string(s.rareValue), formatCost(report.scoap.cc0[id]),
                      formatCost(report.scoap.cc1[id]), formatCost(report.scoap.co[id]), formatFixed(s.score, 2),
                      s.flagged ? "FLAGGED" : ""});
    }
    table.print(out, "  ");
    out << "\n";
}

void printGroup(std::ostream& out, const AnalysisReport& report, const TriggerGroup& group, std::size_t number) {
    const Netlist& netlist = *report.netlist;
    const NetSuspicion& trigger = report.detection.nets[group.triggerNet];
    out << "Trigger group " << number << ": " << countOf(group.members.size(), "net") << ": "
        << joinNames(netlist, group.members, kMembersShown, group.members.size()) << "\n";
    out << "  trigger net     " << gateExpression(netlist, group.triggerNet) << "\n";
    out << "                  rare value " << trigger.rareValue << ", seen in "
        << formatFixed(trigger.rarity * 100.0, 4) << "% of vectors\n";
    if (!group.detailed) {
        out << "  (details skipped: only the top " << report.options.detection.maxDetailedGroups
            << " groups are analysed in depth)\n\n";
        return;
    }
    out << "  driven by       " << countOf(group.supportInputs.size(), "input") << ": "
        << joinNames(netlist, group.supportInputs, kInputsShown, group.supportInputs.size()) << "\n";
    if (group.hasWitness) {
        out << "  activated by    " << (group.supportInputs.size() <= kInputsShown
                                            ? witnessText(netlist, group)
                                            : std::string("(see JSON report: too many inputs to list)"))
            << "\n";
    } else {
        out << "  activated by    never observed in " << formatCount(report.simulation.vectorCount)
            << " vectors (constant, redundant or extremely rare)\n";
    }
    if (group.payload) {
        out << "  likely payload  " << gateExpression(netlist, *group.payload) << "\n";
    } else {
        out << "  likely payload  none found (the trigger feeds no non-rare gate)\n";
    }
    out << "  reaches         " << countOf(group.affectedOutputCount, "output") << ": "
        << joinNames(netlist, group.affectedOutputs, kInputsShown, group.affectedOutputCount) << "\n\n";
}

}  // namespace

void writeConsoleReport(std::ostream& out, const AnalysisReport& report, const ReportContext& context) {
    printSummary(out, report, context);
    printRanking(out, report, context);
    const std::vector<TriggerGroup>& groups = report.detection.groups;
    if (groups.empty()) {
        out << "No net is rarer than the threshold: no trigger candidates found.\n"
               "(Evidence, not proof - see the limitations section of the README.)\n";
        return;
    }
    // Groups beyond the detailed ones are listed in the JSON report.
    const std::size_t shown = std::min(groups.size(), report.options.detection.maxDetailedGroups);
    for (std::size_t g = 0; g < shown; ++g) {
        printGroup(out, report, groups[g], g + 1);
    }
    if (groups.size() > shown) {
        out << "... and " << (groups.size() - shown) << " more trigger groups (listed in the JSON report)\n";
    }
}

}  // namespace trojanscope
