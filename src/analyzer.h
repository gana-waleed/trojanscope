// analyzer.h - runs the whole analysis pipeline and collects everything the
// report writers need into one AnalysisReport.
#ifndef TROJANSCOPE_ANALYZER_H
#define TROJANSCOPE_ANALYZER_H

#include <cstdint>
#include <string>
#include <vector>

#include "detector.h"
#include "netlist.h"
#include "scoap.h"
#include "simulator.h"

namespace trojanscope {

constexpr const char* kVersion = "1.0.0";

struct AnalysisOptions {
    std::uint64_t vectorCount = 1000000;
    std::uint64_t seed = 1;
    bool exhaustive = false;
    DetectionSettings detection;
};

// Wall-clock seconds per stage, measured with a steady clock.
struct StageTimings {
    double parse = 0.0;        // filled in by the caller that parsed the file
    double probability = 0.0;
    double simulate = 0.0;     // includes flattening the netlist for simulation
    double scoap = 0.0;
    double detect = 0.0;
    double analysisTotal = 0.0;
};

struct AnalysisReport {
    const Netlist* netlist = nullptr;  // not owned; must outlive the report
    AnalysisOptions options;
    std::vector<double> analytical;    // P1 from probability propagation
    SimulationResult simulation;
    ScoapResult scoap;
    DetectionResult detection;
    StageTimings timings;

    // Summary statistics over gate nets (inputs excluded).
    std::size_t netsNeverZero = 0;
    std::size_t netsNeverOne = 0;
    std::size_t unobservableNets = 0;
    double maxAnalyticalError = 0.0;   // max |analytical - simulated|
    NetId maxAnalyticalErrorNet = 0;

    double vectorsPerSecond() const;
    double gateEvaluationsPerSecond() const;
};

// Throws std::invalid_argument for impossible options (e.g. --exhaustive on a
// circuit with too many inputs).
AnalysisReport analyzeNetlist(const Netlist& netlist, const AnalysisOptions& options);

}  // namespace trojanscope

#endif  // TROJANSCOPE_ANALYZER_H
