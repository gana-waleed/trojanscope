// test_reports.cpp - formatting helpers, JSON writer, report writers, layout and CLI parsing.
#include <cmath>
#include <limits>
#include <memory>
#include <sstream>

#include "analyzer.h"
#include "bench_parser.h"
#include "circuit_layout.h"
#include "cli.h"
#include "json_writer.h"
#include "report.h"
#include "test_framework.h"
#include "test_helpers.h"
#include "text_format.h"

using namespace trojanscope;

namespace {

bool contains(const std::string& text, const std::string& part) {
    return text.find(part) != std::string::npos;
}

// Structural JSON sanity check: brackets balance outside of strings and the
// document is one value. (make examples additionally runs python's json.tool.)
bool looksLikeValidJson(const std::string& text) {
    std::vector<char> stack;
    bool inString = false;
    for (std::size_t i = 0; i < text.size(); ++i) {
        const char c = text[i];
        if (inString) {
            if (c == '\\') {
                ++i;
            } else if (c == '"') {
                inString = false;
            }
            continue;
        }
        if (c == '"') {
            inString = true;
        } else if (c == '{' || c == '[') {
            stack.push_back(c);
        } else if (c == '}' || c == ']') {
            if (stack.empty() || stack.back() != (c == '}' ? '{' : '[')) {
                return false;
            }
            stack.pop_back();
        }
    }
    // printf-style output of NaN/infinity would be invalid JSON.
    for (const char* bad : {": nan", ": -nan", ": inf", ": -inf"}) {
        if (contains(text, bad)) {
            return false;
        }
    }
    return stack.empty() && !inString;
}

struct Analysed {
    Netlist netlist;
    AnalysisReport report;
};

// The report keeps a pointer to the netlist, so both live in one heap object.
std::unique_ptr<Analysed> analyse(Netlist netlist, AnalysisOptions options = AnalysisOptions{}) {
    auto result = std::make_unique<Analysed>();
    result->netlist = std::move(netlist);
    result->report = analyzeNetlist(result->netlist, options);
    return result;
}

template <typename Writer>
std::string render(Writer writer, const AnalysisReport& report, const std::string& source = "x.bench",
                   std::size_t top = 10) {
    ReportContext context;
    context.sourceName = source;
    context.topCount = top;
    std::ostringstream out;
    writer(out, report, context);
    return out.str();
}

CommandLine parseArgs(const std::vector<std::string>& args) {
    return parseCommandLine(args);
}

}  // namespace

TEST(text_formatting_helpers) {
    CHECK_EQ(formatCount(0), std::string("0"));
    CHECK_EQ(formatCount(999), std::string("999"));
    CHECK_EQ(formatCount(1000), std::string("1,000"));
    CHECK_EQ(formatCount(1000000), std::string("1,000,000"));
    CHECK_EQ(formatCount(123456789), std::string("123,456,789"));
    CHECK_EQ(formatFixed(0.003906, 4), std::string("0.0039"));
    CHECK_EQ(formatDuration(0.0005), std::string("500 us"));
    CHECK_EQ(formatDuration(0.0123), std::string("12.3 ms"));
    CHECK_EQ(formatDuration(2.5), std::string("2.50 s"));
    CHECK_EQ(formatRate(83100000.0), std::string("83.1 M"));
    CHECK_EQ(formatRate(950.0), std::string("950"));
    CHECK_EQ(countOf(1, "input"), std::string("1 input"));
    CHECK_EQ(countOf(0, "gate"), std::string("0 gates"));
    CHECK_EQ(baseName("samples/c17.bench"), std::string("c17"));
}

TEST(escaping_for_html_dot_and_json) {
    CHECK_EQ(htmlEscape("a<b>&\"c'"), std::string("a&lt;b&gt;&amp;&quot;c&#39;"));
    CHECK_EQ(dotEscape("say \"hi\"\\"), std::string("say \\\"hi\\\"\\\\"));
    CHECK_EQ(jsonEscape("q\"\\\n\x01"), std::string("q\\\"\\\\\\n\\u0001"));
}

TEST(json_writer_formats_nested_values) {
    std::ostringstream out;
    JsonWriter json(out);
    json.beginObject();
    json.key("name");
    json.string("c17");
    json.key("list");
    json.beginArray(/*compact=*/true);
    json.integer(1);
    json.number(0.5);
    json.boolean(false);
    json.null();
    json.endArray();
    json.key("empty");
    json.beginObject();
    json.endObject();
    json.key("bad");
    json.number(std::numeric_limits<double>::infinity());
    json.endObject();
    CHECK_EQ(out.str(), std::string("{\n  \"name\": \"c17\",\n  \"list\": [1, 0.5, false, null],\n  \"empty\": {},\n"
                                    "  \"bad\": null\n}\n"));
}

TEST(json_report_is_complete_and_well_formed) {
    const auto a = analyse(parseBenchFile(samplePath("adder4_trojan.bench")));
    const std::string json = render(writeJsonReport, a->report);
    CHECK(looksLikeValidJson(json));
    CHECK(contains(json, "\"trigger_net\": \"n27\""));
    CHECK(contains(json, "\"payload\": \"s2\""));
    CHECK(contains(json, "\"activating_vector\": {\"a0\": 1, \"a1\": 0, \"a2\": 1, \"a3\": 0, \"b0\": 0, \"b1\": 1, "
                         "\"b2\": 0, \"b3\": 1}"));
    CHECK(contains(json, "\"vectors\": 1000000"));
    CHECK(contains(json, "\"name\": \"n27\", \"type\": \"AND\""));
}

TEST(console_report_shows_table_and_groups) {
    const auto a = analyse(parseBenchFile(samplePath("adder4_trojan.bench")));
    const std::string text = render(writeConsoleReport, a->report, "samples/adder4_trojan.bench");
    CHECK(contains(text, "9 inputs, 5 outputs, 28 gates, logic depth 9"));
    CHECK(contains(text, "FLAGGED"));
    CHECK(contains(text, "likely payload  s2 = XOR(n28, n27)"));
    CHECK(contains(text, "activated by    a0=1 a1=0 a2=1 a3=0 b0=0 b1=1 b2=0 b3=1"));
    const auto clean = analyse(parseBenchFile(samplePath("c17.bench")));
    CHECK(contains(render(writeConsoleReport, clean->report), "no trigger candidates found"));
}

TEST(html_report_is_self_contained_and_marks_trojan) {
    const auto a = analyse(parseBenchFile(samplePath("adder4_trojan.bench")));
    const std::string html = render(writeHtmlReport, a->report);
    CHECK(contains(html, "<!DOCTYPE html>"));
    CHECK(contains(html, "<svg"));
    CHECK(contains(html, "TRIGGER"));
    CHECK(contains(html, "PAYLOAD"));
    CHECK(contains(html, "prefers-color-scheme: dark"));
    // No scripts and no external resources of any kind.
    CHECK(!contains(html, "<script"));
    CHECK(!contains(html, "<link"));
    CHECK(!contains(html, "src="));
    CHECK(!contains(html, "url("));
    CHECK(!contains(html, "@import"));
}

TEST(html_and_dot_escape_hostile_net_names) {
    const auto a = analyse(parseBenchString(
        "INPUT(<b>bold</b>)\nINPUT(q\"uote)\nOUTPUT(y&z)\ny&z = AND(<b>bold</b>, q\"uote)\n"));
    const std::string html = render(writeHtmlReport, a->report, "<evil>.bench");
    CHECK(!contains(html, "<b>bold</b>"));
    CHECK(!contains(html, "<evil>"));
    CHECK(contains(html, "&lt;b&gt;bold&lt;/b&gt;"));
    CHECK(contains(html, "y&amp;z"));
    const std::string dot = render(writeDotReport, a->report);
    CHECK(contains(dot, "\"q\\\"uote\""));
    const std::string json = render(writeJsonReport, a->report);
    CHECK(looksLikeValidJson(json));
    CHECK(contains(json, "q\\\"uote"));
}

TEST(html_report_skips_drawing_for_large_circuits) {
    std::string text = "INPUT(a)\nINPUT(b)\nOUTPUT(g400)\ng0 = XOR(a, b)\n";
    for (int i = 1; i <= 400; ++i) {
        text += "g" + std::to_string(i) + " = XNOR(g" + std::to_string(i - 1) + ", a)\n";
    }
    AnalysisOptions options;
    options.vectorCount = 1000;
    const auto a = analyse(parseBenchString(text), options);
    REQUIRE(a->netlist.gateCount() > kMaxGatesForDrawing);
    const std::string html = render(writeHtmlReport, a->report);
    CHECK(!contains(html, "<svg"));
    CHECK(contains(html, "Drawing skipped"));
    CHECK(contains(html, "<table>"));
}

TEST(reports_handle_a_circuit_without_gates) {
    const auto a = analyse(parseBenchString("INPUT(a)\nOUTPUT(a)\n"));
    CHECK(contains(render(writeConsoleReport, a->report), "No gates to rank"));
    CHECK(looksLikeValidJson(render(writeJsonReport, a->report)));
    CHECK(contains(render(writeHtmlReport, a->report), "No trigger candidates"));
    CHECK(contains(render(writeDotReport, a->report), "digraph"));
}

TEST(dot_report_highlights_trigger_and_payload) {
    const auto a = analyse(parseBenchFile(samplePath("adder4_trojan.bench")));
    const std::string dot = render(writeDotReport, a->report, "samples/adder4_trojan.bench");
    CHECK(contains(dot, "digraph \"adder4_trojan\""));
    CHECK(contains(dot, "TRIGGER"));
    CHECK(contains(dot, "PAYLOAD"));
    CHECK(contains(dot, "\"n27\" -> \"s2\" [color=\"#b91c1c\", penwidth=2];"));
}

TEST(layout_places_inputs_left_and_gates_right_of_their_fanins) {
    const Netlist netlist = parseBenchFile(samplePath("adder4_trojan.bench"));
    const CircuitLayout layout = computeLayout(netlist);
    bool inputsLeft = true;
    bool leftToRight = true;
    for (NetId id = 0; id < netlist.netCount(); ++id) {
        if (netlist.net(id).type == GateType::Input) {
            inputsLeft = inputsLeft && layout.column[id] == 0;
        }
        for (NetId source : netlist.net(id).fanin) {
            leftToRight = leftToRight && layout.x[source] < layout.x[id];
        }
    }
    CHECK(inputsLeft);
    CHECK(leftToRight);
    // No two boxes in the same column may overlap.
    bool noOverlap = true;
    for (NetId i = 0; i < netlist.netCount(); ++i) {
        for (NetId j = i + 1; j < netlist.netCount(); ++j) {
            if (layout.column[i] == layout.column[j]) {
                noOverlap = noOverlap && std::fabs(layout.y[i] - layout.y[j]) >= CircuitLayout::kNodeHeight;
            }
        }
    }
    CHECK(noOverlap);
    CHECK(layout.outputPinX > layout.x[netId(netlist, "cout")]);
    CHECK_EQ(layout.outputPinY.size(), netlist.outputs().size());
}

TEST(cli_defaults_and_options) {
    CommandLine cli = parseArgs({"c17.bench"});
    CHECK_EQ(cli.inputPath, std::string("c17.bench"));
    CHECK_EQ(cli.analysis.vectorCount, 1000000ULL);
    CHECK_EQ(cli.analysis.seed, 1ULL);
    CHECK_NEAR(cli.analysis.detection.threshold, 0.01, 0.0);
    CHECK_EQ(cli.topCount, 10u);
    CHECK(!cli.analysis.exhaustive);

    cli = parseArgs({"--vectors", "5000", "--seed=7", "--threshold", "0.05", "--top=3", "--exhaustive",
                     "--json", "r.json", "--dot=r.dot", "--html", "r.html", "net.bench"});
    CHECK_EQ(cli.analysis.vectorCount, 5000ULL);
    CHECK_EQ(cli.analysis.seed, 7ULL);
    CHECK_NEAR(cli.analysis.detection.threshold, 0.05, 1e-15);
    CHECK_EQ(cli.topCount, 3u);
    CHECK(cli.analysis.exhaustive);
    CHECK_EQ(cli.jsonPath, std::string("r.json"));
    CHECK_EQ(cli.dotPath, std::string("r.dot"));
    CHECK_EQ(cli.htmlPath, std::string("r.html"));
    CHECK_EQ(cli.inputPath, std::string("net.bench"));

    CHECK(parseArgs({"--help"}).showHelp);
    CHECK(parseArgs({"-h"}).showHelp);
    CHECK(parseArgs({"--version"}).showVersion);
}

TEST(cli_rejects_bad_arguments) {
    CHECK_THROWS_AS(parseArgs({}), UsageError);
    CHECK_THROWS_AS(parseArgs({"a.bench", "b.bench"}), UsageError);
    CHECK_THROWS_AS(parseArgs({"--frobnicate", "a.bench"}), UsageError);
    CHECK_THROWS_AS(parseArgs({"a.bench", "--vectors"}), UsageError);
    CHECK_THROWS_AS(parseArgs({"--vectors", "0", "a.bench"}), UsageError);
    CHECK_THROWS_AS(parseArgs({"--vectors", "1e6", "a.bench"}), UsageError);
    CHECK_THROWS_AS(parseArgs({"--vectors", "-5", "a.bench"}), UsageError);
    CHECK_THROWS_AS(parseArgs({"--vectors", "99999999999999999999999", "a.bench"}), UsageError);
    CHECK_THROWS_AS(parseArgs({"--threshold", "0", "a.bench"}), UsageError);
    CHECK_THROWS_AS(parseArgs({"--threshold", "0.6", "a.bench"}), UsageError);
    CHECK_THROWS_AS(parseArgs({"--threshold", "abc", "a.bench"}), UsageError);
    CHECK_THROWS_AS(parseArgs({"--threshold", "0.01x", "a.bench"}), UsageError);
    CHECK_THROWS_AS(parseArgs({"--top", "0", "a.bench"}), UsageError);
}
