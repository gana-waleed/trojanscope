// test_detection.cpp - end-to-end detection on the samples and on small crafted circuits.
#include <algorithm>
#include <cmath>

#include "analyzer.h"
#include "bench_parser.h"
#include "test_framework.h"
#include "test_helpers.h"

using namespace trojanscope;

namespace {

std::vector<std::string> names(const Netlist& netlist, const std::vector<NetId>& ids) {
    std::vector<std::string> result;
    for (NetId id : ids) {
        result.push_back(netlist.net(id).name);
    }
    return result;
}

std::vector<std::string> flaggedNames(const AnalysisReport& report) {
    std::vector<std::string> result;
    for (NetId id = 0; id < report.netlist->netCount(); ++id) {
        if (report.detection.nets[id].flagged) {
            result.push_back(report.netlist->net(id).name);
        }
    }
    std::sort(result.begin(), result.end());
    return result;
}

std::string joined(const std::vector<std::string>& items) {
    std::string text;
    for (const std::string& item : items) {
        text += (text.empty() ? "" : " ") + item;
    }
    return text;
}

}  // namespace

TEST(clean_samples_have_no_flagged_nets_at_default_threshold) {
    for (const char* file : {"c17.bench", "adder4.bench", "s27.bench"}) {
        const Netlist netlist = parseBenchFile(samplePath(file));
        const AnalysisReport report = analyzeNetlist(netlist, AnalysisOptions{});
        CHECK_EQ(report.detection.flaggedCount, 0u);
        CHECK(report.detection.groups.empty());
    }
}

TEST(trojan_trigger_is_flagged_and_its_payload_identified) {
    const Netlist netlist = parseBenchFile(samplePath("adder4_trojan.bench"));
    const AnalysisReport report = analyzeNetlist(netlist, AnalysisOptions{});
    const DetectionResult& d = report.detection;

    CHECK_EQ(joined(flaggedNames(report)), std::string("n27"));
    REQUIRE(!d.ranking.empty());
    CHECK_EQ(netlist.net(d.ranking.front()).name, std::string("n27"));  // ranked #1
    CHECK_NEAR(d.nets[netId(netlist, "n27")].p1, 1.0 / 256.0, 0.0005);
    CHECK_EQ(d.nets[netId(netlist, "n27")].rareValue, 1);

    REQUIRE(d.groups.size() == 1u);
    const TriggerGroup& group = d.groups.front();
    CHECK_EQ(netlist.net(group.triggerNet).name, std::string("n27"));
    REQUIRE(group.payload.has_value());
    CHECK_EQ(netlist.net(*group.payload).name, std::string("s2"));
    CHECK_EQ(joined(names(netlist, group.supportInputs)), std::string("a0 a1 a2 a3 b0 b1 b2 b3"));
    CHECK_EQ(joined(names(netlist, group.affectedOutputs)), std::string("s2"));

    // The activating vector must be exactly a = 0101, b = 1010.
    REQUIRE(group.hasWitness);
    REQUIRE(group.witness.size() == 8u);
    const std::vector<bool> expected = {true, false, true, false, false, true, false, true};
    CHECK(group.witness == expected);
}

TEST(exhaustive_mode_gives_exact_trigger_probability) {
    const Netlist netlist = parseBenchFile(samplePath("adder4_trojan.bench"));
    AnalysisOptions options;
    options.exhaustive = true;
    const AnalysisReport report = analyzeNetlist(netlist, options);
    CHECK_EQ(report.simulation.vectorCount, 512ULL);
    CHECK_NEAR(report.detection.nets[netId(netlist, "n27")].p1, 2.0 / 512.0, 1e-15);
    CHECK_NEAR(report.detection.nets[netId(netlist, "n25")].p1, 1.0 / 16.0, 1e-15);
    CHECK_EQ(joined(flaggedNames(report)), std::string("n27"));
}

TEST(higher_threshold_groups_the_whole_trigger_tree) {
    // At threshold 0.1 the 1/16 partial terms are flagged too. They are wired
    // to n27, so all three must form ONE group whose trigger is still n27.
    const Netlist netlist = parseBenchFile(samplePath("adder4_trojan.bench"));
    AnalysisOptions options;
    options.detection.threshold = 0.1;
    const AnalysisReport report = analyzeNetlist(netlist, options);
    CHECK_EQ(joined(flaggedNames(report)), std::string("n25 n26 n27"));
    REQUIRE(report.detection.groups.size() == 1u);
    const TriggerGroup& group = report.detection.groups.front();
    CHECK_EQ(group.members.size(), 3u);
    CHECK_EQ(netlist.net(group.triggerNet).name, std::string("n27"));
    REQUIRE(group.payload.has_value());
    CHECK_EQ(netlist.net(*group.payload).name, std::string("s2"));
}

TEST(separate_rare_regions_form_separate_groups) {
    // Region 1: a chain t1 (1/16) -> t2 (1/64) -> t3 (1/128) -> t4 (1/256), payload y.
    // Region 2: an unrelated 7-input AND (1/128) feeding an OR, payload z.
    const Netlist netlist = parseBenchString(
        "INPUT(a)\nINPUT(b)\nINPUT(c)\nINPUT(d)\nINPUT(e)\nINPUT(f)\nINPUT(g)\nINPUT(h)\n"
        "INPUT(k1)\nINPUT(k2)\nINPUT(k3)\nINPUT(k4)\nINPUT(k5)\nINPUT(k6)\nINPUT(k7)\nINPUT(m)\n"
        "OUTPUT(y)\nOUTPUT(z)\n"
        "t1 = AND(a, b, c, d)\nt2 = AND(t1, e, f)\nt3 = AND(t2, g)\nt4 = AND(t3, h)\n"
        "fun = OR(a, m)\ny = XOR(fun, t4)\n"
        "r = AND(k1, k2, k3, k4, k5, k6, k7)\nz = OR(r, m)\n");
    const AnalysisReport report = analyzeNetlist(netlist, AnalysisOptions{});
    CHECK_EQ(joined(flaggedNames(report)), std::string("r t3 t4"));
    REQUIRE(report.detection.groups.size() == 2u);
    for (const TriggerGroup& group : report.detection.groups) {
        const std::string trigger = netlist.net(group.triggerNet).name;
        REQUIRE(group.payload.has_value());
        if (trigger == "t4") {
            CHECK_EQ(group.members.size(), 2u);  // t3 and t4
            CHECK_EQ(netlist.net(*group.payload).name, std::string("y"));
            CHECK_EQ(group.supportInputs.size(), 8u);
        } else {
            CHECK_EQ(trigger, std::string("r"));
            CHECK_EQ(netlist.net(*group.payload).name, std::string("z"));
        }
    }
    // The rarer region (t4, 1/256) must be listed first.
    CHECK_EQ(netlist.net(report.detection.groups.front().triggerNet).name, std::string("t4"));
}

TEST(payload_prefers_xor_merge_points) {
    // The trigger feeds an OR and an XOR, both mixing in functional signals and
    // both reaching an output. The XOR (bit flip) is the textbook payload.
    const Netlist netlist = parseBenchString(
        "INPUT(a)\nINPUT(b)\nINPUT(c)\nINPUT(d)\nINPUT(e)\nINPUT(f)\nINPUT(g)\nINPUT(h)\nINPUT(x)\nINPUT(w)\n"
        "OUTPUT(o1)\nOUTPUT(o2)\n"
        "t = AND(a, b, c, d, e, f, g, h)\no1 = OR(t, x)\no2 = XOR(t, w)\n");
    const AnalysisReport report = analyzeNetlist(netlist, AnalysisOptions{});
    REQUIRE(report.detection.groups.size() == 1u);
    const TriggerGroup& group = report.detection.groups.front();
    CHECK_EQ(group.mergeGates.size(), 2u);
    REQUIRE(group.payload.has_value());
    CHECK_EQ(netlist.net(*group.payload).name, std::string("o2"));
    CHECK_EQ(group.affectedOutputCount, 1u);
}

TEST(constant_nets_are_flagged_without_a_witness) {
    // y is never 1 (a AND NOT a). Rarity 0 is clamped to 1/N for the score.
    const Netlist netlist = parseBenchString("INPUT(a)\nINPUT(b)\nOUTPUT(o)\nna = NOT(a)\ny = AND(a, na)\no = OR(y, b)\n");
    AnalysisOptions options;
    options.vectorCount = 4096;
    const AnalysisReport report = analyzeNetlist(netlist, options);
    const NetSuspicion& y = report.detection.nets[netId(netlist, "y")];
    CHECK(y.flagged);
    CHECK_NEAR(y.rarity, 0.0, 0.0);
    CHECK_NEAR(y.rarityBits, std::log2(0.5 * 4096.0), 1e-9);
    CHECK_EQ(report.netsNeverOne, 1u);
    REQUIRE(report.detection.groups.size() == 1u);
    CHECK(!report.detection.groups.front().hasWitness);
}

TEST(scores_are_ranked_and_inputs_excluded) {
    const Netlist netlist = parseBenchFile(samplePath("adder4_trojan.bench"));
    const AnalysisReport report = analyzeNetlist(netlist, AnalysisOptions{});
    const DetectionResult& d = report.detection;
    CHECK_EQ(d.ranking.size(), netlist.gateCount());
    bool sorted = true;
    for (std::size_t i = 1; i < d.ranking.size(); ++i) {
        sorted = sorted && d.nets[d.ranking[i - 1]].score >= d.nets[d.ranking[i]].score;
    }
    CHECK(sorted);
    bool inputsUnranked = true;
    for (NetId id : netlist.inputs()) {
        inputsUnranked = inputsUnranked && d.nets[id].rank == 0 && !d.nets[id].flagged;
    }
    CHECK(inputsUnranked);
    // Balanced nets (sum bits, P(1) ~ 0.5) carry almost no rarity evidence.
    CHECK(d.nets[netId(netlist, "s0")].rarityBits < 0.01);
    // Every score lies between rarityBits and twice rarityBits (multiplier in [1, 2]).
    bool bounded = true;
    for (NetId id : d.ranking) {
        const NetSuspicion& s = d.nets[id];
        bounded = bounded && s.score >= s.rarityBits - 1e-12 && s.score <= 2.0 * s.rarityBits + 1e-12;
    }
    CHECK(bounded);
}

TEST(flagging_follows_the_threshold_exactly) {
    const Netlist netlist = parseBenchFile(samplePath("adder4_trojan.bench"));
    for (double threshold : {0.001, 0.01, 0.1, 0.3}) {
        AnalysisOptions options;
        options.detection.threshold = threshold;
        options.vectorCount = 100000;
        const AnalysisReport report = analyzeNetlist(netlist, options);
        bool consistent = true;
        for (NetId id = 0; id < netlist.netCount(); ++id) {
            const NetSuspicion& s = report.detection.nets[id];
            consistent = consistent && s.flagged == (!s.isInput && s.rarity < threshold);
        }
        CHECK(consistent);
    }
}
