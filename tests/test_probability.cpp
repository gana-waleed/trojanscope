// test_probability.cpp - analytical signal probability, including its known limitation.
#include "bench_parser.h"
#include "probability.h"
#include "simulator.h"
#include "test_framework.h"
#include "test_helpers.h"

using namespace trojanscope;

TEST(gate_probability_for_simple_gates) {
    const double eps = 1e-12;
    CHECK_NEAR(gateProbability(GateType::And, {0.5, 0.5}), 0.25, eps);
    CHECK_NEAR(gateProbability(GateType::And, {0.5, 0.5, 0.5}), 0.125, eps);
    CHECK_NEAR(gateProbability(GateType::Nand, {0.5, 0.5}), 0.75, eps);
    CHECK_NEAR(gateProbability(GateType::Or, {0.5, 0.5}), 0.75, eps);
    CHECK_NEAR(gateProbability(GateType::Nor, {0.5, 0.5}), 0.25, eps);
    CHECK_NEAR(gateProbability(GateType::Xor, {0.5, 0.5}), 0.5, eps);
    CHECK_NEAR(gateProbability(GateType::Xnor, {0.5, 0.5}), 0.5, eps);
    CHECK_NEAR(gateProbability(GateType::Not, {0.25}), 0.75, eps);
    CHECK_NEAR(gateProbability(GateType::Buf, {0.3}), 0.3, eps);
    // Non-uniform inputs: P(a xor b) = pa + pb - 2 pa pb.
    CHECK_NEAR(gateProbability(GateType::Xor, {0.25, 0.25}), 0.375, eps);
    CHECK_NEAR(gateProbability(GateType::Xor, {0.1, 0.2, 0.3}),
               // a^b first, then ^c
               (0.1 + 0.2 - 2 * 0.1 * 0.2) + 0.3 - 2 * (0.1 + 0.2 - 2 * 0.1 * 0.2) * 0.3, eps);
    CHECK_NEAR(gateProbability(GateType::Or, {0.1, 0.2}), 1.0 - 0.9 * 0.8, eps);
}

TEST(analytical_probabilities_propagate_through_a_circuit) {
    const Netlist netlist = parseBenchString(
        "INPUT(a)\nINPUT(b)\nINPUT(c)\nOUTPUT(y)\nn1 = AND(a, b)\ny = OR(n1, c)\nz = NOT(n1)\nOUTPUT(z)\n");
    const std::vector<double> p = analyticalProbabilities(netlist);
    CHECK_NEAR(p[netId(netlist, "a")], 0.5, 1e-12);
    CHECK_NEAR(p[netId(netlist, "n1")], 0.25, 1e-12);
    CHECK_NEAR(p[netId(netlist, "y")], 1.0 - 0.75 * 0.5, 1e-12);
    CHECK_NEAR(p[netId(netlist, "z")], 0.75, 1e-12);
}

TEST(analytical_probabilities_are_exact_without_reconvergent_fanout) {
    // A fanout-free tree: every gate input is independent, so the
    // independence assumption holds and analysis equals exhaustive simulation.
    const Netlist netlist = parseBenchString(
        "INPUT(a)\nINPUT(b)\nINPUT(c)\nINPUT(d)\nINPUT(e)\nOUTPUT(y)\n"
        "n1 = NAND(a, b)\nn2 = XOR(c, d)\nn3 = NOR(n2, e)\ny = AND(n1, n3)\n");
    const std::vector<double> p = analyticalProbabilities(netlist);
    const SimulationResult exact = simulateExhaustive(netlist);
    for (NetId id = 0; id < netlist.netCount(); ++id) {
        CHECK_NEAR(p[id], exact.probabilityOfOne(id), 1e-12);
    }
}

TEST(analytical_probabilities_fail_on_reconvergent_fanout) {
    // a reaches y along two paths (directly and through NOT), so the two AND
    // inputs are perfectly correlated. The truth is P(y) = 0, but the
    // independence assumption predicts 0.5 * 0.5 = 0.25. This is the documented
    // limitation, and the reason detection uses simulation instead.
    const Netlist netlist = parseBenchString("INPUT(a)\nOUTPUT(y)\nna = NOT(a)\ny = AND(a, na)\n");
    const std::vector<double> p = analyticalProbabilities(netlist);
    const SimulationResult exact = simulateExhaustive(netlist);
    CHECK_NEAR(p[netId(netlist, "y")], 0.25, 1e-12);
    CHECK_NEAR(exact.probabilityOfOne(netId(netlist, "y")), 0.0, 1e-12);
}
