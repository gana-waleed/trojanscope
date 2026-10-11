// report_json.cpp - the complete machine-readable report (--json FILE).
#include "json_writer.h"
#include "report.h"

namespace trojanscope {
namespace {

void writeCost(JsonWriter& json, ScoapCost cost) {
    if (cost == kInfiniteCost) {
        json.null();  // unobservable / saturated
    } else {
        json.integer(static_cast<long long>(cost));
    }
}

void writeNameList(JsonWriter& json, const Netlist& netlist, const std::vector<NetId>& ids) {
    json.beginArray(/*compact=*/true);
    for (NetId id : ids) {
        json.string(netlist.net(id).name);
    }
    json.endArray();
}

void writeCircuit(JsonWriter& json, const AnalysisReport& report, const ReportContext& context) {
    const Netlist& netlist = *report.netlist;
    json.key("circuit");
    json.beginObject();
    json.key("source");            json.string(context.sourceName);
    json.key("inputs");            json.integer(static_cast<long long>(netlist.inputs().size()));
    json.key("primary_inputs");    json.integer(static_cast<long long>(netlist.primaryInputCount()));
    json.key("flip_flops");        json.integer(static_cast<long long>(netlist.flipFlopCount()));
    json.key("outputs");           json.integer(static_cast<long long>(netlist.outputs().size()));
    json.key("primary_outputs");   json.integer(static_cast<long long>(netlist.primaryOutputCount()));
    json.key("gates");             json.integer(static_cast<long long>(netlist.gateCount()));
    json.key("nets");              json.integer(static_cast<long long>(netlist.netCount()));
    json.key("depth");             json.integer(netlist.depth());
    json.key("full_scan_assumption");
    json.string("DFF outputs are treated as pseudo-primary inputs, DFF inputs as pseudo-primary outputs");
    json.endObject();
}

void writeSettings(JsonWriter& json, const AnalysisReport& report) {
    const DetectionSettings& d = report.options.detection;
    json.key("settings");
    json.beginObject();
    json.key("mode");
    json.string(report.simulation.mode == SimulationMode::Exhaustive ? "exhaustive" : "random");
    json.key("vectors");           json.integer(static_cast<long long>(report.simulation.vectorCount));
    json.key("seed");              json.integer(static_cast<long long>(report.simulation.seed));
    json.key("threshold");         json.number(d.threshold);
    json.key("control_weight");    json.number(d.controlWeight);
    json.key("observe_weight");    json.number(d.observeWeight);
    json.key("score_formula");
    json.string("log2(0.5 / max(rarity, 1/vectors)) * (1 + control_weight * control_term + observe_weight * observe_term)");
    json.endObject();
}

void writeTimingAndStats(JsonWriter& json, const AnalysisReport& report) {
    const StageTimings& t = report.timings;
    json.key("timing_seconds");
    json.beginObject();
    json.key("parse");             json.number(t.parse);
    json.key("probability");       json.number(t.probability);
    json.key("simulate");          json.number(t.simulate);
    json.key("scoap");             json.number(t.scoap);
    json.key("detect");            json.number(t.detect);
    json.key("analysis_total");    json.number(t.analysisTotal);
    json.endObject();

    json.key("summary");
    json.beginObject();
    json.key("vectors_per_second");         json.number(report.vectorsPerSecond());
    json.key("gate_evaluations_per_second"); json.number(report.gateEvaluationsPerSecond());
    json.key("flagged_nets");               json.integer(static_cast<long long>(report.detection.flaggedCount));
    json.key("trigger_groups");             json.integer(static_cast<long long>(report.detection.groups.size()));
    json.key("nets_never_zero");            json.integer(static_cast<long long>(report.netsNeverZero));
    json.key("nets_never_one");             json.integer(static_cast<long long>(report.netsNeverOne));
    json.key("unobservable_nets");          json.integer(static_cast<long long>(report.unobservableNets));
    json.key("max_analytical_error");       json.number(report.maxAnalyticalError);
    json.key("max_analytical_error_net");
    json.string(report.netlist->gateCount() > 0 ? report.netlist->net(report.maxAnalyticalErrorNet).name : "");
    json.endObject();
}

void writeNet(JsonWriter& json, const AnalysisReport& report, NetId id) {
    const Netlist& netlist = *report.netlist;
    const Net& net = netlist.net(id);
    const NetSuspicion& s = report.detection.nets[id];
    json.beginObject(/*compact=*/true);
    json.key("name");           json.string(net.name);
    json.key("type");           json.string(displayType(netlist, id));
    json.key("level");          json.integer(net.level);
    json.key("fanin");          writeNameList(json, netlist, net.fanin);
    json.key("is_output");      json.boolean(netlist.isOutput(id));
    json.key("p1_simulated");   json.number(s.p1);
    json.key("p1_analytical");  json.number(report.analytical[id]);
    json.key("rarity");         json.number(s.rarity);
    json.key("rare_value");     json.integer(s.rareValue);
    json.key("cc0");            writeCost(json, report.scoap.cc0[id]);
    json.key("cc1");            writeCost(json, report.scoap.cc1[id]);
    json.key("co");             writeCost(json, report.scoap.co[id]);
    if (s.isInput) {
        json.key("rank");       json.null();
    } else {
        json.key("rarity_bits");   json.number(s.rarityBits);
        json.key("control_term");  json.number(s.controlTerm);
        json.key("observe_term");  json.number(s.observeTerm);
        json.key("score");         json.number(s.score);
        json.key("rank");          json.integer(static_cast<long long>(s.rank));
    }
    json.key("flagged");        json.boolean(s.flagged);
    json.endObject();
}

void writeGroup(JsonWriter& json, const AnalysisReport& report, const TriggerGroup& group, std::size_t number) {
    const Netlist& netlist = *report.netlist;
    json.beginObject();
    json.key("id");             json.integer(static_cast<long long>(number));
    json.key("trigger_net");    json.string(netlist.net(group.triggerNet).name);
    json.key("trigger_rare_value"); json.integer(report.detection.nets[group.triggerNet].rareValue);
    json.key("max_score");      json.number(group.maxScore);
    json.key("members");        writeNameList(json, netlist, group.members);
    json.key("detailed");       json.boolean(group.detailed);
    if (group.detailed) {
        json.key("support_inputs"); writeNameList(json, netlist, group.supportInputs);
        json.key("activating_vector");
        if (group.hasWitness) {
            json.beginObject(/*compact=*/true);
            for (std::size_t i = 0; i < group.supportInputs.size(); ++i) {
                json.key(netlist.net(group.supportInputs[i]).name);
                json.integer(group.witness[i] ? 1 : 0);
            }
            json.endObject();
        } else {
            json.null();
        }
        json.key("merge_gates");    writeNameList(json, netlist, group.mergeGates);
        json.key("payload");
        if (group.payload) {
            json.string(netlist.net(*group.payload).name);
            json.key("payload_gate"); json.string(gateExpression(netlist, *group.payload));
        } else {
            json.null();
        }
        json.key("affected_outputs");      writeNameList(json, netlist, group.affectedOutputs);
        json.key("affected_output_count"); json.integer(static_cast<long long>(group.affectedOutputCount));
    }
    json.endObject();
}

}  // namespace

void writeJsonReport(std::ostream& out, const AnalysisReport& report, const ReportContext& context) {
    JsonWriter json(out);
    json.beginObject();
    json.key("tool");
    json.beginObject(/*compact=*/true);
    json.key("name");    json.string("TrojanScope");
    json.key("version"); json.string(kVersion);
    json.endObject();
    writeCircuit(json, report, context);
    writeSettings(json, report);
    writeTimingAndStats(json, report);

    json.key("trigger_groups");
    json.beginArray();
    for (std::size_t g = 0; g < report.detection.groups.size(); ++g) {
        writeGroup(json, report, report.detection.groups[g], g + 1);
    }
    json.endArray();

    // Gate nets in rank order, then inputs, so the most interesting rows come first.
    json.key("nets");
    json.beginArray();
    for (NetId id : report.detection.ranking) {
        writeNet(json, report, id);
    }
    for (NetId id : report.netlist->inputs()) {
        writeNet(json, report, id);
    }
    json.endArray();
    json.endObject();
}

}  // namespace trojanscope
