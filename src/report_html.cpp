// report_html.cpp - a single self-contained HTML file (--html FILE).
//
// "Self-contained" means: no scripts, no external fonts, stylesheets or images.
// The circuit is drawn as inline SVG computed by circuit_layout.cpp, colors
// come from CSS variables so light and dark mode (prefers-color-scheme) both
// work, and every name from the input file goes through htmlEscape().
#include <algorithm>

#include "circuit_layout.h"
#include "report.h"
#include "text_format.h"

namespace trojanscope {
namespace {

const char* const kStyles = R"CSS(
:root {
  --bg: #f5f6f8; --surface: #ffffff; --text: #1a1f26; --muted: #5d6775; --border: #e2e5ea;
  --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
  --sans: system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  --flag-fill: #fde3e3; --flag-stroke: #c0262d; --flag-text: #9f1d22;
  --watch-fill: #fdf1d6; --watch-stroke: #b26a00;
  --normal-fill: #f0f2f5; --normal-stroke: #8b95a3;
  --input-fill: #e2effa; --input-stroke: #2b6cb0;
  --payload-fill: #ece6fb; --payload-stroke: #6a3fcf;
  --edge: #b3bac4; --ok-fill: #e2f3e9; --ok-stroke: #1f7a4d;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0f1217; --surface: #171b22; --text: #e6e9ed; --muted: #9aa3af; --border: #2a313b;
    --flag-fill: #4a1c20; --flag-stroke: #f0626a; --flag-text: #ff9aa0;
    --watch-fill: #45330f; --watch-stroke: #e0a23a;
    --normal-fill: #232933; --normal-stroke: #6c7686;
    --input-fill: #16314c; --input-stroke: #63a4e6;
    --payload-fill: #2f2350; --payload-stroke: #a689f0;
    --edge: #4c5563; --ok-fill: #15382a; --ok-stroke: #4cc38a;
  }
}
* { box-sizing: border-box; }
html { -webkit-text-size-adjust: 100%; }
body { margin: 0; background: var(--bg); color: var(--text); font: 15px/1.55 var(--sans); }
.page { max-width: 1120px; margin: 0 auto; padding: 28px 16px 48px; }
header.top { margin-bottom: 20px; }
.brand { font: 600 12px var(--mono); letter-spacing: .12em; text-transform: uppercase; color: var(--flag-stroke); }
h1 { font-size: 26px; line-height: 1.2; margin: 6px 0 4px; }
h2 { font-size: 18px; margin: 0 0 12px; }
.sub { color: var(--muted); margin: 0; overflow-wrap: anywhere; }
code, .mono { font-family: var(--mono); font-size: .92em; overflow-wrap: anywhere; }
section { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 18px; margin: 16px 0; }
.verdict { border-left: 5px solid var(--flag-stroke); background: var(--flag-fill); }
.verdict.clean { border-left-color: var(--ok-stroke); background: var(--ok-fill); }
.verdict p { margin: 0; }
.cards { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 10px; background: none; border: 0; padding: 0; }
.card { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 12px 14px; }
.card .label { color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: .05em; }
.card .value { font-size: 22px; font-weight: 650; margin-top: 2px; font-variant-numeric: tabular-nums; }
.card .value.alert { color: var(--flag-text); }
.group { border: 1px solid var(--border); border-radius: 10px; padding: 14px; margin-top: 12px; }
.group h3 { margin: 0 0 10px; font-size: 16px; }
dl { display: grid; grid-template-columns: minmax(110px, max-content) 1fr; gap: 6px 16px; margin: 0; }
dt { color: var(--muted); }
dd { margin: 0; min-width: 0; }
.chip { display: inline-block; font: 12.5px var(--mono); padding: 1px 7px; margin: 2px 4px 2px 0; border-radius: 6px; background: var(--normal-fill); border: 1px solid var(--border); }
.chip.one { background: var(--flag-fill); border-color: var(--flag-stroke); }
.legend { display: flex; flex-wrap: wrap; gap: 8px 18px; margin: 0 0 12px; padding: 0; list-style: none; color: var(--muted); font-size: 13px; }
.legend li { display: flex; align-items: center; gap: 6px; }
.swatch { width: 18px; height: 12px; border-radius: 3px; border: 2px solid; display: inline-block; }
.sw-input { background: var(--input-fill); border-color: var(--input-stroke); }
.sw-normal { background: var(--normal-fill); border-color: var(--normal-stroke); }
.sw-watch { background: var(--watch-fill); border-color: var(--watch-stroke); }
.sw-flagged { background: var(--flag-fill); border-color: var(--flag-stroke); }
.sw-payload { background: var(--payload-fill); border-color: var(--payload-stroke); }
.sw-edge { height: 0; border-width: 2px 0 0; border-color: var(--flag-stroke); border-radius: 0; }
.scroll { overflow-x: auto; -webkit-overflow-scrolling: touch; }
.figure { border: 1px solid var(--border); border-radius: 10px; background: var(--bg); }
.figure svg { display: block; width: 100%; height: auto; margin: 0 auto; }
.note { color: var(--muted); font-size: 14px; margin: 8px 0 0; }
table { border-collapse: collapse; width: 100%; font-size: 13.5px; font-variant-numeric: tabular-nums; }
th, td { padding: 7px 9px; border-bottom: 1px solid var(--border); text-align: right; white-space: nowrap; }
th { color: var(--muted); font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: .04em; }
th.l, td.l { text-align: left; }
tr.flagged td { background: var(--flag-fill); }
tr.watch td { background: var(--watch-fill); }
.status { font: 600 11px var(--sans); letter-spacing: .05em; text-transform: uppercase; }
.status.flagged { color: var(--flag-text); }
.method p, .method li { color: var(--muted); }
.method ul { padding-left: 20px; margin: 6px 0 0; }
footer { color: var(--muted); font-size: 13px; text-align: center; margin-top: 24px; }
svg text { fill: var(--text); }
svg .name { font: 600 11.5px var(--mono); }
svg .meta { font: 10px var(--sans); fill: var(--muted); }
svg .colhead { font: 600 10px var(--sans); fill: var(--muted); letter-spacing: .06em; text-transform: uppercase; }
svg .edge { fill: none; stroke: var(--edge); stroke-width: 1.2; }
svg .edge.hot { stroke: var(--flag-stroke); stroke-width: 2.4; }
svg .node rect { stroke-width: 1.4; }
svg .n-input rect { fill: var(--input-fill); stroke: var(--input-stroke); }
svg .n-normal rect { fill: var(--normal-fill); stroke: var(--normal-stroke); }
svg .n-watch rect { fill: var(--watch-fill); stroke: var(--watch-stroke); stroke-width: 1.8; }
svg .n-flagged rect { fill: var(--flag-fill); stroke: var(--flag-stroke); stroke-width: 2.6; }
svg .n-payload rect { fill: var(--payload-fill); stroke: var(--payload-stroke); stroke-width: 2.6; }
svg .pin rect { fill: var(--surface); stroke: var(--normal-stroke); stroke-dasharray: 3 2; }
svg .badge text { font: 700 9px var(--sans); fill: #ffffff; letter-spacing: .08em; }
svg .badge.trigger rect { fill: var(--flag-stroke); }
svg .badge.payload rect { fill: var(--payload-stroke); }
@media (max-width: 560px) {
  h1 { font-size: 22px; }
  .cards { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .card .value { font-size: 19px; }
  section { padding: 14px; }
  dl { grid-template-columns: 1fr; gap: 2px; }
  dd { margin-bottom: 8px; }
}
)CSS";

// SVG coordinates with one decimal: plenty of precision, compact output.
std::string num(double value) {
    return formatFixed(value, 1);
}

// Shortens long names to fit the node boxes without cutting a UTF-8
// character in half (continuation bytes look like 10xxxxxx).
std::string shortName(const std::string& name, std::size_t maxBytes) {
    if (name.size() <= maxBytes) {
        return name;
    }
    std::size_t cut = maxBytes - 1;
    while (cut > 0 && (static_cast<unsigned char>(name[cut]) & 0xC0) == 0x80) {
        --cut;
    }
    return name.substr(0, cut) + "\xE2\x80\xA6";  // U+2026 horizontal ellipsis
}

const char* nodeClass(Suspicion level, bool isPayload) {
    if (isPayload) {
        return "n-payload";
    }
    switch (level) {
    case Suspicion::Input:   return "n-input";
    case Suspicion::Watch:   return "n-watch";
    case Suspicion::Flagged: return "n-flagged";
    case Suspicion::Normal:  break;
    }
    return "n-normal";
}

std::string percent(double fraction) {
    return formatFixed(fraction * 100.0, fraction < 0.001 ? 4 : 2) + "%";
}

void writeHead(std::ostream& out, const ReportContext& context) {
    out << "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
        << "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
        << "<meta name=\"color-scheme\" content=\"light dark\">\n"
        << "<title>TrojanScope report - " << htmlEscape(baseName(context.sourceName)) << "</title>\n"
        << "<style>" << kStyles << "</style>\n</head>\n<body>\n<div class=\"page\">\n";
}

void writePageHeader(std::ostream& out, const ReportContext& context) {
    out << "<header class=\"top\">\n<div class=\"brand\">TrojanScope " << kVersion << "</div>\n"
        << "<h1>Hardware-trojan trigger analysis</h1>\n"
        << "<p class=\"sub\">Netlist <code>" << htmlEscape(context.sourceName)
        << "</code> &middot; rare-net simulation + SCOAP testability</p>\n</header>\n";
}

void writeVerdict(std::ostream& out, const AnalysisReport& report) {
    const Netlist& netlist = *report.netlist;
    const auto& groups = report.detection.groups;
    if (groups.empty()) {
        out << "<section class=\"verdict clean\"><p><strong>No trigger candidates.</strong> No net takes a value "
               "in fewer than "
            << percent(report.options.detection.threshold)
            << " of the simulated vectors. This is evidence, not proof: a trojan designed to avoid rare "
               "nets, or a sequential (time-bomb) trigger, would not show up here.</p></section>\n";
        return;
    }
    const TriggerGroup& top = groups.front();
    const NetSuspicion& trigger = report.detection.nets[top.triggerNet];
    out << "<section class=\"verdict\"><p><strong>" << groups.size() << " candidate trigger group"
        << (groups.size() == 1 ? "" : "s") << " found.</strong> The top suspect, <code>"
        << htmlEscape(netlist.net(top.triggerNet).name) << "</code>, takes its rare value " << trigger.rareValue
        << " in only " << percent(trigger.rarity) << " of random vectors";
    if (top.payload) {
        out << " and feeds <code>" << htmlEscape(gateExpression(netlist, *top.payload))
            << "</code>, which reaches " << countOf(top.affectedOutputCount, "output");
    }
    out << ".</p></section>\n";
}

void writeCard(std::ostream& out, const std::string& label, const std::string& value, bool alert = false) {
    out << "<div class=\"card\"><div class=\"label\">" << htmlEscape(label) << "</div><div class=\"value"
        << (alert ? " alert" : "") << "\">" << htmlEscape(value) << "</div></div>\n";
}

void writeCards(std::ostream& out, const AnalysisReport& report) {
    const Netlist& netlist = *report.netlist;
    out << "<section class=\"cards\" aria-label=\"Summary\">\n";
    writeCard(out, "Inputs", std::to_string(netlist.inputs().size()));
    writeCard(out, "Outputs", std::to_string(netlist.outputs().size()));
    writeCard(out, "Gates", formatCount(netlist.gateCount()));
    writeCard(out, "Logic depth", std::to_string(netlist.depth()));
    writeCard(out, report.simulation.mode == SimulationMode::Exhaustive ? "Vectors (exhaustive)" : "Random vectors",
              formatCount(report.simulation.vectorCount));
    writeCard(out, "Simulation time", formatDuration(report.timings.simulate));
    writeCard(out, "Throughput", formatRate(report.vectorsPerSecond()) + " vec/s");
    writeCard(out, "Flagged nets", std::to_string(report.detection.flaggedCount), report.detection.flaggedCount > 0);
    out << "</section>\n";
}

void writeNameChips(std::ostream& out, const Netlist& netlist, const std::vector<NetId>& ids, std::size_t total) {
    for (NetId id : ids) {
        out << "<span class=\"chip\">" << htmlEscape(netlist.net(id).name) << "</span>";
    }
    if (total > ids.size()) {
        out << " <span class=\"note\">+" << (total - ids.size()) << " more</span>";
    }
}

void writeGroups(std::ostream& out, const AnalysisReport& report) {
    const Netlist& netlist = *report.netlist;
    const auto& groups = report.detection.groups;
    if (groups.empty()) {
        return;
    }
    constexpr std::size_t kGroupsShown = 10;
    constexpr std::size_t kChipsShown = 24;
    out << "<section>\n<h2>Candidate trigger groups</h2>\n"
        << "<p class=\"note\">Flagged nets that are wired to each other form one group. The trigger net is the "
           "group's downstream end; the payload is where the group merges into normal (non-rare) logic.</p>\n";
    for (std::size_t g = 0; g < groups.size() && g < kGroupsShown; ++g) {
        const TriggerGroup& group = groups[g];
        const NetSuspicion& trigger = report.detection.nets[group.triggerNet];
        out << "<div class=\"group\">\n<h3>Group " << (g + 1) << " &middot; trigger <code>"
            << htmlEscape(netlist.net(group.triggerNet).name) << "</code></h3>\n<dl>\n";
        out << "<dt>Trigger gate</dt><dd><code>" << htmlEscape(gateExpression(netlist, group.triggerNet))
            << "</code></dd>\n";
        out << "<dt>Rare value</dt><dd>" << trigger.rareValue << ", seen in " << percent(trigger.rarity)
            << " of vectors (P(1) = " << formatFixed(trigger.p1, 6) << ")</dd>\n";
        std::vector<NetId> members(group.members.begin(),
                                   group.members.begin() + static_cast<long>(std::min(group.members.size(), kChipsShown)));
        out << "<dt>Members</dt><dd>";
        writeNameChips(out, netlist, members, group.members.size());
        out << "</dd>\n";
        if (group.detailed) {
            out << "<dt>Driven by</dt><dd>" << countOf(group.supportInputs.size(), "input") << "</dd>\n";
            out << "<dt>Activating vector</dt><dd>";
            if (group.hasWitness) {
                for (std::size_t i = 0; i < group.supportInputs.size() && i < 64; ++i) {
                    out << "<span class=\"chip" << (group.witness[i] ? " one" : "") << "\">"
                        << htmlEscape(netlist.net(group.supportInputs[i]).name) << "=" << (group.witness[i] ? 1 : 0)
                        << "</span>";
                }
                if (group.supportInputs.size() > 64) {
                    out << " <span class=\"note\">(full vector in the JSON report)</span>";
                }
                out << "<div class=\"note\">First random vector in which the trigger fired; inputs not listed "
                       "are don't-care.</div>";
            } else {
                out << "never observed in " << formatCount(report.simulation.vectorCount)
                    << " vectors (constant, redundant or extremely rare)";
            }
            out << "</dd>\n<dt>Likely payload</dt><dd>";
            if (group.payload) {
                out << "<code>" << htmlEscape(gateExpression(netlist, *group.payload)) << "</code>";
            } else {
                out << "none found (the group feeds no non-rare gate)";
            }
            out << "</dd>\n<dt>Reaches outputs</dt><dd>";
            writeNameChips(out, netlist, group.affectedOutputs, group.affectedOutputCount);
            out << "</dd>\n";
        }
        out << "</dl>\n</div>\n";
    }
    if (groups.size() > kGroupsShown) {
        out << "<p class=\"note\">" << (groups.size() - kGroupsShown)
            << " more groups are listed in the JSON report.</p>\n";
    }
    out << "</section>\n";
}

void writeEdge(std::ostream& out, double x1, double y1, double x2, double y2, bool hot) {
    // Cubic Bezier with horizontal tangents at both ends: a smooth "S" that
    // leaves the driver going right and enters the gate going right.
    const double bend = (x2 - x1) / 2.0;
    out << "<path class=\"edge" << (hot ? " hot" : "") << "\" d=\"M" << num(x1) << " " << num(y1) << " C"
        << num(x1 + bend) << " " << num(y1) << " " << num(x2 - bend) << " " << num(y2) << " " << num(x2) << " "
        << num(y2) << "\"/>\n";
}

void writeBadge(std::ostream& out, double nodeX, double nodeY, const char* kind, const char* text) {
    const double width = 58.0;
    const double x = nodeX + CircuitLayout::kNodeWidth / 2.0 - width / 2.0;
    out << "<g class=\"badge " << kind << "\"><rect x=\"" << num(x) << "\" y=\"" << num(nodeY - 13.0)
        << "\" width=\"" << num(width) << "\" height=\"12\" rx=\"6\"/><text x=\""
        << num(nodeX + CircuitLayout::kNodeWidth / 2.0) << "\" y=\"" << num(nodeY - 4.0)
        << "\" text-anchor=\"middle\">" << text << "</text></g>\n";
}

void writeSvg(std::ostream& out, const AnalysisReport& report) {
    const Netlist& netlist = *report.netlist;
    const CircuitLayout layout = computeLayout(netlist);
    const std::vector<bool> isPayload = payloadMask(report);
    std::vector<bool> isTrigger(netlist.netCount(), false);
    for (const TriggerGroup& group : report.detection.groups) {
        isTrigger[group.triggerNet] = true;
    }
    const double w = CircuitLayout::kNodeWidth;
    const double h = CircuitLayout::kNodeHeight;

    // The drawing shrinks to fit the page, but never below 75% of its natural
    // size (text would get too small); below that the container scrolls.
    out << "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"" << num(layout.width) << "\" height=\""
        << num(layout.height) << "\" viewBox=\"0 0 " << num(layout.width) << " " << num(layout.height)
        << "\" style=\"max-width: " << num(layout.width) << "px; min-width: " << num(0.75 * layout.width)
        << "px\" role=\"img\" aria-label=\"Gate-level circuit, inputs on the left and outputs on the right\">\n";

    // Column labels.
    for (std::size_t c = 0; c < layout.columnX.size(); ++c) {
        const bool pins = c + 1 == layout.columnX.size();
        const double width = pins ? CircuitLayout::kPinWidth : w;
        const std::string label = pins ? "outputs" : (c == 0 ? "inputs" : "level " + std::to_string(c));
        out << "<text class=\"colhead\" x=\"" << num(layout.columnX[c] + width / 2.0) << "\" y=\"34\" "
            << "text-anchor=\"middle\">" << label << "</text>\n";
    }

    // Edges first so nodes are painted on top of them. Hot edges (leaving a
    // flagged net) go last so they are not hidden under normal ones.
    for (int pass = 0; pass < 2; ++pass) {
        const bool hotPass = pass == 1;
        for (NetId id = 0; id < netlist.netCount(); ++id) {
            const Net& net = netlist.net(id);
            for (std::size_t k = 0; k < net.fanin.size(); ++k) {
                const NetId source = net.fanin[k];
                const bool hot = report.detection.nets[source].flagged;
                if (hot != hotPass) {
                    continue;
                }
                // Spread multiple inputs along the gate's left edge.
                const double entryY = layout.y[id] + h * static_cast<double>(k + 1) /
                                                         static_cast<double>(net.fanin.size() + 1);
                writeEdge(out, layout.x[source] + w, layout.y[source] + h / 2.0, layout.x[id], entryY, hot);
            }
        }
    }
    const std::vector<NetId>& outputs = netlist.outputs();
    for (std::size_t i = 0; i < outputs.size(); ++i) {
        const NetId driver = outputs[i];
        writeEdge(out, layout.x[driver] + w, layout.y[driver] + h / 2.0, layout.outputPinX,
                  layout.outputPinY[i] + CircuitLayout::kPinHeight / 2.0, report.detection.nets[driver].flagged);
    }

    // Nodes, each with a native SVG tooltip (<title>) - works without JavaScript.
    for (NetId id = 0; id < netlist.netCount(); ++id) {
        const Net& net = netlist.net(id);
        const NetSuspicion& s = report.detection.nets[id];
        const double x = layout.x[id];
        const double y = layout.y[id];
        out << "<g class=\"node " << nodeClass(classify(report, id), isPayload[id]) << "\"><title>"
            << htmlEscape(gateExpression(netlist, id)) << "&#10;P(1) = " << formatFixed(s.p1, 6)
            << ", rarity = " << formatFixed(s.rarity, 6) << "&#10;CC0 = " << formatCost(report.scoap.cc0[id])
            << ", CC1 = " << formatCost(report.scoap.cc1[id]) << ", CO = " << formatCost(report.scoap.co[id]);
        if (!s.isInput) {
            out << "&#10;score = " << formatFixed(s.score, 2) << " (rank " << s.rank << ")";
        }
        out << "</title><rect x=\"" << num(x) << "\" y=\"" << num(y) << "\" width=\"" << num(w) << "\" height=\""
            << num(h) << "\" rx=\"" << (s.isInput ? "17" : "6") << "\"/>"
            << "<text class=\"name\" x=\"" << num(x + w / 2.0) << "\" y=\"" << num(y + 15.0)
            << "\" text-anchor=\"middle\">" << htmlEscape(shortName(net.name, 11)) << "</text>"
            << "<text class=\"meta\" x=\"" << num(x + w / 2.0) << "\" y=\"" << num(y + 28.0)
            << "\" text-anchor=\"middle\">" << htmlEscape(displayType(netlist, id));
        if (!s.isInput) {
            out << " &#183; " << formatFixed(s.p1, s.p1 < 0.01 || s.p1 > 0.99 ? 4 : 2);
        }
        out << "</text></g>\n";
    }
    for (std::size_t i = 0; i < outputs.size(); ++i) {
        const std::string& name = netlist.net(outputs[i]).name;
        out << "<g class=\"pin\"><title>output " << htmlEscape(name) << "</title><rect x=\""
            << num(layout.outputPinX) << "\" y=\"" << num(layout.outputPinY[i]) << "\" width=\""
            << num(CircuitLayout::kPinWidth) << "\" height=\"" << num(CircuitLayout::kPinHeight)
            << "\" rx=\"11\"/><text class=\"meta\" x=\"" << num(layout.outputPinX + CircuitLayout::kPinWidth / 2.0)
            << "\" y=\"" << num(layout.outputPinY[i] + 15.0) << "\" text-anchor=\"middle\">"
            << htmlEscape(shortName(name, 10)) << "</text></g>\n";
    }
    for (NetId id = 0; id < netlist.netCount(); ++id) {
        if (isTrigger[id]) {
            writeBadge(out, layout.x[id], layout.y[id], "trigger", "TRIGGER");
        } else if (isPayload[id]) {
            writeBadge(out, layout.x[id], layout.y[id], "payload", "PAYLOAD");
        }
    }
    out << "</svg>\n";
}

void writeCircuit(std::ostream& out, const AnalysisReport& report) {
    const Netlist& netlist = *report.netlist;
    const double threshold = report.options.detection.threshold;
    out << "<section>\n<h2>Circuit view</h2>\n";
    if (netlist.gateCount() > kMaxGatesForDrawing) {
        out << "<p class=\"note\">Drawing skipped: " << formatCount(netlist.gateCount()) << " gates is more than the "
            << kMaxGatesForDrawing
            << "-gate limit for a readable diagram. The ranked table below has the full results; for large "
               "circuits use <code>--dot</code> with Graphviz.</p>\n</section>\n";
        return;
    }
    out << "<ul class=\"legend\">"
        << "<li><span class=\"swatch sw-input\"></span>input</li>"
        << "<li><span class=\"swatch sw-normal\"></span>normal</li>"
        << "<li><span class=\"swatch sw-watch\"></span>rarity &lt; " << formatFixed(10.0 * threshold, 3)
        << " (watch)</li>"
        << "<li><span class=\"swatch sw-flagged\"></span>rarity &lt; " << formatFixed(threshold, 3)
        << " (flagged)</li>"
        << "<li><span class=\"swatch sw-payload\"></span>likely payload</li>"
        << "<li><span class=\"swatch sw-edge\"></span>signal from a flagged net</li></ul>\n";
    out << "<div class=\"scroll figure\">\n";
    writeSvg(out, report);
    out << "</div>\n<p class=\"note\">Columns are logic levels (inputs left, outputs right). Each box shows the "
           "net name, its gate type and the simulated P(1). Hover a box for SCOAP values and its score. On "
           "small screens, scroll the drawing sideways.</p>\n</section>\n";
}

void writeTable(std::ostream& out, const AnalysisReport& report, const ReportContext& context) {
    const Netlist& netlist = *report.netlist;
    const auto& ranking = report.detection.ranking;
    const std::size_t rows = std::min(context.topCount, ranking.size());
    out << "<section>\n<h2>Most suspicious nets</h2>\n<p class=\"note\">Top " << rows << " of "
        << formatCount(ranking.size())
        << " gate nets by score. P(1) analytic assumes independent inputs and is shown for comparison only; "
           "decisions use the simulated value.</p>\n";
    out << "<div class=\"scroll\"><table>\n<thead><tr><th>#</th><th class=\"l\">Net</th><th class=\"l\">Gate</th>"
           "<th>Level</th><th>P(1) sim</th><th>P(1) analytic</th><th>Rarity</th><th>Rare</th><th>CC0</th>"
           "<th>CC1</th><th>CO</th><th>Score</th><th class=\"l\">Status</th></tr></thead>\n<tbody>\n";
    for (std::size_t i = 0; i < rows; ++i) {
        const NetId id = ranking[i];
        const NetSuspicion& s = report.detection.nets[id];
        const Suspicion level = classify(report, id);
        const char* rowClass = level == Suspicion::Flagged ? " class=\"flagged\""
                               : level == Suspicion::Watch ? " class=\"watch\""
                                                           : "";
        const char* status = level == Suspicion::Flagged ? "<span class=\"status flagged\">flagged</span>"
                             : level == Suspicion::Watch ? "<span class=\"status\">watch</span>"
                                                         : "";
        out << "<tr" << rowClass << "><td>" << (i + 1) << "</td><td class=\"l mono\">"
            << htmlEscape(netlist.net(id).name) << "</td><td class=\"l\">" << displayType(netlist, id) << "</td><td>"
            << netlist.net(id).level << "</td><td>" << formatFixed(s.p1, 6) << "</td><td>"
            << formatFixed(report.analytical[id], 6) << "</td><td>" << formatFixed(s.rarity, 6) << "</td><td>"
            << s.rareValue << "</td><td>" << formatCost(report.scoap.cc0[id]) << "</td><td>"
            << formatCost(report.scoap.cc1[id]) << "</td><td>" << formatCost(report.scoap.co[id]) << "</td><td>"
            << formatFixed(s.score, 2) << "</td><td class=\"l\">" << status << "</td></tr>\n";
    }
    out << "</tbody>\n</table></div>\n</section>\n";
}

void writeMethod(std::ostream& out, const AnalysisReport& report) {
    const SimulationResult& sim = report.simulation;
    out << "<section class=\"method\">\n<h2>How to read this report</h2>\n<ul>\n"
        << "<li><strong>Rarity</strong> = min(P(1), P(0)) measured by bit-parallel logic simulation of "
        << formatCount(sim.vectorCount)
        << (sim.mode == SimulationMode::Exhaustive ? " (all) input vectors"
                                                    : " random input vectors (seed " + std::to_string(sim.seed) + ")")
        << ". A net is <strong>flagged</strong> when rarity &lt; " << report.options.detection.threshold
        << ": hardware-trojan triggers are built to stay inactive in normal operation, so they show up as "
           "rare nets.</li>\n"
        << "<li><strong>Score</strong> = log2(0.5 / rarity) &times; (1 + 0.5 &middot; control + 0.5 &middot; "
           "observe), where control and observe are the SCOAP CC of the rare value and CO, log-scaled to "
           "[0, 1] within this circuit. Simulation evidence dominates; testability can at most double it.</li>\n"
        << "<li><strong>SCOAP</strong>: CC0/CC1 = effort to force a net to 0/1 from the inputs, CO = effort to "
           "observe it at an output (higher = harder, inf = unobservable).</li>\n"
        << "<li><strong>Assumptions</strong>: random, independent inputs; DFFs handled with the full-scan model "
           "(Q = pseudo-input, D = pseudo-output). This is a screening heuristic: rare logic can be legitimate "
           "(false positives), and trojans designed to avoid rare nets or triggered by sequences over time can be "
           "missed.</li>\n</ul>\n</section>\n";
}

}  // namespace

void writeHtmlReport(std::ostream& out, const AnalysisReport& report, const ReportContext& context) {
    writeHead(out, context);
    writePageHeader(out, context);
    writeVerdict(out, report);
    writeCards(out, report);
    writeGroups(out, report);
    writeCircuit(out, report);
    writeTable(out, report, context);
    writeMethod(out, report);
    out << "<footer>Generated by TrojanScope " << kVersion
        << " &middot; defensive hardware-security analysis by Gana Waleed &middot; MIT License</footer>\n"
        << "</div>\n</body>\n</html>\n";
}

}  // namespace trojanscope
