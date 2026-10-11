// analyzer.cpp - pipeline: probability -> simulation -> SCOAP -> detection.
#include "analyzer.h"

#include <cmath>

#include "probability.h"
#include "stopwatch.h"

namespace trojanscope {

double AnalysisReport::vectorsPerSecond() const {
    return timings.simulate > 0.0 ? static_cast<double>(simulation.vectorCount) / timings.simulate : 0.0;
}

double AnalysisReport::gateEvaluationsPerSecond() const {
    return vectorsPerSecond() * static_cast<double>(netlist ? netlist->gateCount() : 0);
}

namespace {

void computeSummary(AnalysisReport& report) {
    const Netlist& netlist = *report.netlist;
    for (NetId id = 0; id < netlist.netCount(); ++id) {
        if (report.scoap.co[id] == kInfiniteCost) {
            ++report.unobservableNets;
        }
        if (netlist.net(id).type == GateType::Input) {
            continue;
        }
        const std::uint64_t ones = report.simulation.onesCount[id];
        report.netsNeverOne += ones == 0 ? 1 : 0;
        report.netsNeverZero += ones == report.simulation.vectorCount ? 1 : 0;
        // The gap between the independence-based estimate and simulation is a
        // direct, visible measure of reconvergent fanout in the circuit.
        const double error = std::fabs(report.analytical[id] - report.simulation.probabilityOfOne(id));
        if (error > report.maxAnalyticalError) {
            report.maxAnalyticalError = error;
            report.maxAnalyticalErrorNet = id;
        }
    }
}

}  // namespace

AnalysisReport analyzeNetlist(const Netlist& netlist, const AnalysisOptions& options) {
    AnalysisReport report;
    report.netlist = &netlist;
    report.options = options;
    const Stopwatch total;

    Stopwatch stage;
    report.analytical = analyticalProbabilities(netlist);
    report.timings.probability = stage.seconds();

    stage = Stopwatch();
    report.simulation = options.exhaustive ? simulateExhaustive(netlist)
                                           : simulateRandom(netlist, options.vectorCount, options.seed);
    report.timings.simulate = stage.seconds();

    stage = Stopwatch();
    report.scoap = computeScoap(netlist);
    report.timings.scoap = stage.seconds();

    stage = Stopwatch();
    report.detection = detectTriggers(netlist, report.simulation, report.scoap, options.detection);
    report.timings.detect = stage.seconds();

    computeSummary(report);
    report.timings.analysisTotal = total.seconds();
    return report;
}

}  // namespace trojanscope
