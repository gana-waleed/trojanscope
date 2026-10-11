// report.h - the four output formats, plus helpers they share.
#ifndef TROJANSCOPE_REPORT_H
#define TROJANSCOPE_REPORT_H

#include <cstddef>
#include <ostream>
#include <string>
#include <vector>

#include "analyzer.h"

namespace trojanscope {

struct ReportContext {
    std::string sourceName;    // shown in headers, e.g. "samples/c17.bench"
    std::size_t topCount = 10; // rows in the ranking table
};

void writeConsoleReport(std::ostream& out, const AnalysisReport& report, const ReportContext& context);
void writeJsonReport(std::ostream& out, const AnalysisReport& report, const ReportContext& context);
void writeDotReport(std::ostream& out, const AnalysisReport& report, const ReportContext& context);
void writeHtmlReport(std::ostream& out, const AnalysisReport& report, const ReportContext& context);

// The HTML report draws the circuit only up to this many gates; beyond that a
// drawing is unreadable and the file would get huge, so only tables are shown.
constexpr std::size_t kMaxGatesForDrawing = 400;

// ---- shared helpers (report_common.cpp) ----

// How a net is colored in the DOT and HTML views.
enum class Suspicion { Input, Normal, Watch, Flagged };
// Flagged: rarity < threshold. Watch: rarity < 10 x threshold (worth a look,
// e.g. the partial terms of a trigger). Normal: everything else.
Suspicion classify(const AnalysisReport& report, NetId id);

// "AND", "NOT", ... and "DFF" for flip-flop outputs, "INPUT" for primary inputs.
std::string displayType(const Netlist& netlist, NetId id);
// "s2 = XOR(n28, n27)" - the defining line of a gate, as in the .bench file.
std::string gateExpression(const Netlist& netlist, NetId id);
// SCOAP value as text; "inf" for unobservable/saturated.
std::string formatCost(ScoapCost cost);
// "a0=1 a1=0 ..." for a trigger group's activating vector.
std::string witnessText(const Netlist& netlist, const TriggerGroup& group);
// Space-separated list of net names, shortened to 'limit' names plus "(+N more)".
std::string joinNames(const Netlist& netlist, const std::vector<NetId>& ids, std::size_t limit,
                      std::size_t totalCount);
// The payload gate of each detailed group (for highlighting).
std::vector<bool> payloadMask(const AnalysisReport& report);
// "1 input", "3 inputs": a count with a correctly pluralised noun.
std::string countOf(std::size_t count, const std::string& noun);
// Base name of a path without directory and extension: "samples/c17.bench" -> "c17".
std::string baseName(const std::string& path);

}  // namespace trojanscope

#endif  // TROJANSCOPE_REPORT_H
