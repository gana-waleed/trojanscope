// test_parser.cpp - .bench parsing, DFF handling, levelization and every error kind.
#include "bench_parser.h"
#include "test_framework.h"
#include "test_helpers.h"

using namespace trojanscope;

namespace {

// Parses 'text' and checks it fails with the expected error kind and line.
// Returns the message so callers can check its wording too.
std::string expectError(const std::string& text, ErrorKind expectedKind, int expectedLine, const char* file,
                        int line) {
    try {
        parseBenchString(text);
    } catch (const NetlistError& error) {
        testing::record(error.kind() == expectedKind, "error kind for: " + std::string(error.what()), file, line);
        testing::checkEqual(error.line(), expectedLine, "error.line()", "expected line", file, line);
        return error.message();
    }
    testing::record(false, "expected a NetlistError, but parsing succeeded", file, line);
    return "";
}

#define EXPECT_ERROR(text, kind, line) expectError((text), (kind), (line), __FILE__, __LINE__)

bool contains(const std::string& text, const std::string& part) {
    return text.find(part) != std::string::npos;
}

}  // namespace

TEST(parser_reads_c17) {
    const Netlist netlist = parseBenchFile(samplePath("c17.bench"));
    CHECK_EQ(netlist.inputs().size(), 5u);
    CHECK_EQ(netlist.outputs().size(), 2u);
    CHECK_EQ(netlist.gateCount(), 6u);
    CHECK_EQ(netlist.depth(), 3);
    // Lower-case "nand" in the file must be recognised.
    CHECK(netlist.net(netId(netlist, "G22gat")).type == GateType::Nand);
    CHECK(netlist.net(netId(netlist, "G22gat")).isPrimaryOutput);
    CHECK_EQ(netlist.net(netId(netlist, "G16gat")).level, 2);
    CHECK_EQ(netlist.net(netId(netlist, "G16gat")).fanin.size(), 2u);
    CHECK_EQ(netlist.net(netId(netlist, "G11gat")).fanout.size(), 2u);  // G16gat and G19gat
}

TEST(parser_reads_adder_samples) {
    const Netlist clean = parseBenchFile(samplePath("adder4.bench"));
    CHECK_EQ(clean.inputs().size(), 9u);
    CHECK_EQ(clean.outputs().size(), 5u);
    CHECK_EQ(clean.gateCount(), 20u);
    CHECK_EQ(clean.depth(), 9);
    const Netlist trojan = parseBenchFile(samplePath("adder4_trojan.bench"));
    CHECK_EQ(trojan.gateCount(), 28u);
    CHECK_EQ(trojan.net(netId(trojan, "n27")).fanin.size(), 2u);
}

TEST(parser_accepts_comments_case_forward_references_and_crlf) {
    const std::string text =
        "# header comment\r\n"
        "\r\n"
        "input( a )\r\n"
        "INPUT(b)   # trailing comment\r\n"
        "Output(y)\r\n"
        "y = nand(n1, b)\r\n"         // n1 is used before it is defined
        "n1 = BUFF(a)\r\n"
        "n2 = Buf(n1)\r\n"
        "OUTPUT(n2)\r\n";
    const Netlist netlist = parseBenchString(text);
    CHECK_EQ(netlist.inputs().size(), 2u);
    CHECK_EQ(netlist.outputs().size(), 2u);
    CHECK(netlist.net(netId(netlist, "n1")).type == GateType::Buf);
    CHECK(netlist.net(netId(netlist, "y")).type == GateType::Nand);
    CHECK_EQ(netlist.net(netId(netlist, "y")).level, 2);
}

TEST(parser_accepts_unusual_but_legal_names) {
    const Netlist netlist = parseBenchString("INPUT(bus[3])\nINPUT(x.y)\nOUTPUT(out<1>)\nout<1> = AND(bus[3], x.y)\n");
    CHECK(netlist.find("bus[3]").has_value());
    CHECK(netlist.find("out<1>").has_value());
}

TEST(parser_applies_full_scan_to_dffs) {
    const Netlist netlist = parseBenchFile(samplePath("s27.bench"));
    CHECK_EQ(netlist.inputs().size(), 7u);        // 4 primary + 3 DFF outputs
    CHECK_EQ(netlist.primaryInputCount(), 4u);
    CHECK_EQ(netlist.flipFlopCount(), 3u);
    CHECK_EQ(netlist.outputs().size(), 4u);       // G17 + 3 DFF inputs
    CHECK_EQ(netlist.primaryOutputCount(), 1u);
    CHECK_EQ(netlist.gateCount(), 10u);
    CHECK(netlist.net(netId(netlist, "G5")).isPseudoInput);
    CHECK(netlist.net(netId(netlist, "G5")).type == GateType::Input);
    CHECK(netlist.net(netId(netlist, "G10")).isPseudoOutput);
    CHECK(netlist.net(netId(netlist, "G11")).isPseudoOutput);
    CHECK(netlist.isOutput(netId(netlist, "G13")));
}

TEST(levelization_orders_every_gate_after_its_fanins) {
    const Netlist netlist = parseBenchFile(samplePath("adder4_trojan.bench"));
    std::vector<std::size_t> position(netlist.netCount());
    const auto& order = netlist.topologicalOrder();
    REQUIRE(order.size() == netlist.netCount());
    for (std::size_t i = 0; i < order.size(); ++i) {
        position[order[i]] = i;
    }
    bool ordered = true;
    bool levelsConsistent = true;
    for (NetId id = 0; id < netlist.netCount(); ++id) {
        const Net& net = netlist.net(id);
        int expectedLevel = 0;
        for (NetId source : net.fanin) {
            ordered = ordered && position[source] < position[id];
            expectedLevel = std::max(expectedLevel, netlist.net(source).level + 1);
        }
        levelsConsistent = levelsConsistent && net.level == expectedLevel;
    }
    CHECK(ordered);
    CHECK(levelsConsistent);
    CHECK_EQ(netlist.net(netId(netlist, "cout")).level, 9);
    CHECK_EQ(netlist.net(netId(netlist, "n27")).level, 3);
}

TEST(parser_reports_syntax_errors_with_line_numbers) {
    EXPECT_ERROR("INPUT(a)\nthis is not bench\n", ErrorKind::Syntax, 2);
    EXPECT_ERROR("INPUT(a\nOUTPUT(a)\n", ErrorKind::Syntax, 1);
    EXPECT_ERROR("INPUT(a)\nOUTPUT(y)\ny = AND(a, a) extra\n", ErrorKind::Syntax, 3);
    EXPECT_ERROR("INPUT(a)\nOUTPUT(y)\ny = AND(a,,a)\n", ErrorKind::Syntax, 3);
    EXPECT_ERROR("INPUT(a)\nOUTPUT(y)\ny = AND(a, a,)\n", ErrorKind::Syntax, 3);
    EXPECT_ERROR("INPUT(a)\nOUTPUT(y)\ny = z = AND(a)\n", ErrorKind::Syntax, 3);
    EXPECT_ERROR("INPUT(a)\nOUTPUT(y)\n = AND(a)\n", ErrorKind::Syntax, 3);
    EXPECT_ERROR("INPUT(a b)\n", ErrorKind::Syntax, 1);
    EXPECT_ERROR("INPUT(a)\nWIRE(b)\n", ErrorKind::Syntax, 2);
    EXPECT_ERROR("INPUT(a)\nOUTPUT(y)\ny = (a)\n", ErrorKind::Syntax, 3);
}

TEST(parser_reports_unknown_gate_types) {
    const std::string message = EXPECT_ERROR("INPUT(a)\nINPUT(b)\nOUTPUT(y)\ny = MUX(a, b)\n", ErrorKind::UnknownGate, 4);
    CHECK(contains(message, "MUX"));
}

TEST(parser_reports_wrong_fanin_counts) {
    EXPECT_ERROR("INPUT(a)\nINPUT(b)\nOUTPUT(y)\ny = NOT(a, b)\n", ErrorKind::BadFanin, 4);
    EXPECT_ERROR("INPUT(a)\nOUTPUT(y)\ny = AND()\n", ErrorKind::BadFanin, 3);
    EXPECT_ERROR("INPUT(a)\nINPUT(b)\nOUTPUT(y)\ny = BUFF(a, b)\n", ErrorKind::BadFanin, 4);
    EXPECT_ERROR("INPUT(a)\nINPUT(b)\nOUTPUT(a)\nq = DFF(a, b)\n", ErrorKind::BadFanin, 4);
}

TEST(parser_reports_undefined_nets) {
    std::string message = EXPECT_ERROR("INPUT(a)\nOUTPUT(y)\ny = AND(a, ghost)\n", ErrorKind::UndefinedNet, 3);
    CHECK(contains(message, "ghost"));
    message = EXPECT_ERROR("INPUT(a)\nOUTPUT(nowhere)\nb = NOT(a)\n", ErrorKind::UndefinedNet, 2);
    CHECK(contains(message, "nowhere"));
    EXPECT_ERROR("INPUT(a)\nOUTPUT(a)\nq = DFF(missing)\n", ErrorKind::UndefinedNet, 3);
}

TEST(parser_reports_duplicate_definitions) {
    std::string message =
        EXPECT_ERROR("INPUT(a)\nOUTPUT(y)\ny = NOT(a)\ny = BUFF(a)\n", ErrorKind::DuplicateDefinition, 4);
    CHECK(contains(message, "first definition on line 3"));
    EXPECT_ERROR("INPUT(a)\nINPUT(a)\nOUTPUT(a)\n", ErrorKind::DuplicateDefinition, 2);
    EXPECT_ERROR("INPUT(a)\nOUTPUT(a)\na = NOT(a)\n", ErrorKind::DuplicateDefinition, 3);
    EXPECT_ERROR("INPUT(a)\nOUTPUT(y)\nq = DFF(a)\nq = NOT(a)\ny = BUFF(q)\n", ErrorKind::DuplicateDefinition, 4);
    EXPECT_ERROR("INPUT(a)\nOUTPUT(a)\nOUTPUT(a)\n", ErrorKind::DuplicateOutput, 3);
}

TEST(parser_reports_combinational_cycles_with_the_loop) {
    const std::string message = EXPECT_ERROR(
        "INPUT(x)\nOUTPUT(c)\na = AND(x, c)\nb = OR(a, x)\nc = NOT(b)\n", ErrorKind::CombinationalCycle, 3);
    CHECK(contains(message, "a -> b -> c -> a"));
    // A self-loop is the smallest possible cycle.
    EXPECT_ERROR("INPUT(x)\nOUTPUT(z)\nz = AND(x, z)\n", ErrorKind::CombinationalCycle, 3);
    // The same loop through a DFF is legal: full-scan cuts it open.
    const Netlist cut = parseBenchString("INPUT(x)\nOUTPUT(c)\nq = DFF(c)\na = AND(x, q)\nc = NOT(a)\n");
    CHECK_EQ(cut.flipFlopCount(), 1u);
}

TEST(parser_rejects_circuits_without_inputs_or_outputs) {
    EXPECT_ERROR("", ErrorKind::EmptyCircuit, 0);
    EXPECT_ERROR("# only a comment\n", ErrorKind::EmptyCircuit, 0);
    EXPECT_ERROR("INPUT(a)\nb = NOT(a)\n", ErrorKind::EmptyCircuit, 0);
}

TEST(parser_reports_unreadable_files) {
    try {
        parseBenchFile(samplePath("does_not_exist.bench"));
        CHECK(false);
    } catch (const NetlistError& error) {
        CHECK(error.kind() == ErrorKind::Io);
        CHECK(contains(error.message(), "does_not_exist.bench"));
    }
}

TEST(netlist_error_text_includes_line_prefix) {
    const NetlistError error(ErrorKind::Syntax, 7, "something is wrong");
    CHECK_EQ(std::string(error.what()), std::string("line 7: something is wrong"));
    CHECK_EQ(error.message(), std::string("something is wrong"));
}
