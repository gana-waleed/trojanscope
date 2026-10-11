// test_scoap.cpp - SCOAP values checked against hand calculations.
#include "bench_parser.h"
#include "scoap.h"
#include "test_framework.h"
#include "test_helpers.h"

using namespace trojanscope;

// Hand calculation (also worked through in docs/HOW-IT-WORKS.md):
//   inputs a, b, c:  CC0 = CC1 = 1
//   n1 = AND(a, b):  CC0 = min(1, 1) + 1 = 2      CC1 = 1 + 1 + 1 = 3
//   y  = OR(n1, c):  CC0 = 2 + 1 + 1 = 4          CC1 = min(3, 1) + 1 = 2
//   CO(y) = 0 (output)
//   CO(n1) = CO(y) + CC0(c) + 1 = 2               (c must be 0 to see n1)
//   CO(c)  = CO(y) + CC0(n1) + 1 = 3
//   CO(a)  = CO(n1) + CC1(b) + 1 = 4              (b must be 1 to see a)
TEST(scoap_and_or_circuit_matches_hand_calculation) {
    const Netlist netlist = parseBenchString("INPUT(a)\nINPUT(b)\nINPUT(c)\nOUTPUT(y)\nn1 = AND(a, b)\ny = OR(n1, c)\n");
    const ScoapResult s = computeScoap(netlist);
    const NetId a = netId(netlist, "a"), b = netId(netlist, "b"), c = netId(netlist, "c");
    const NetId n1 = netId(netlist, "n1"), y = netId(netlist, "y");
    CHECK_EQ(s.cc0[a], 1ULL);
    CHECK_EQ(s.cc1[a], 1ULL);
    CHECK_EQ(s.cc0[n1], 2ULL);
    CHECK_EQ(s.cc1[n1], 3ULL);
    CHECK_EQ(s.cc0[y], 4ULL);
    CHECK_EQ(s.cc1[y], 2ULL);
    CHECK_EQ(s.co[y], 0ULL);
    CHECK_EQ(s.co[n1], 2ULL);
    CHECK_EQ(s.co[c], 3ULL);
    CHECK_EQ(s.co[a], 4ULL);
    CHECK_EQ(s.co[b], 4ULL);
}

// Inverter, XOR and NAND with a fanout stem (a feeds two gates):
//   na = NOT(a):      CC0 = CC1(a) + 1 = 2        CC1 = 2
//   x  = XOR(a, b):   CC0 = min(1+1, 1+1) + 1 = 3 CC1 = 3
//   z  = NAND(na, x): CC0 = 2 + 3 + 1 = 6         CC1 = min(2, 3) + 1 = 3
//   CO(na) = 0 + CC1(x) + 1 = 4
//   CO(x)  = 0 + CC1(na) + 1 = 3
//   CO(a)  = min(via na: 4 + 1, via x: 3 + min(1, 1) + 1) = 5
//   CO(b)  = 3 + min(CC0(a), CC1(a)) + 1 = 5
TEST(scoap_not_xor_nand_with_fanout_stem) {
    const Netlist netlist = parseBenchString("INPUT(a)\nINPUT(b)\nOUTPUT(z)\nna = NOT(a)\nx = XOR(a, b)\nz = NAND(na, x)\n");
    const ScoapResult s = computeScoap(netlist);
    const NetId a = netId(netlist, "a"), b = netId(netlist, "b");
    const NetId na = netId(netlist, "na"), x = netId(netlist, "x"), z = netId(netlist, "z");
    CHECK_EQ(s.cc0[na], 2ULL);
    CHECK_EQ(s.cc1[na], 2ULL);
    CHECK_EQ(s.cc0[x], 3ULL);
    CHECK_EQ(s.cc1[x], 3ULL);
    CHECK_EQ(s.cc0[z], 6ULL);
    CHECK_EQ(s.cc1[z], 3ULL);
    CHECK_EQ(s.co[na], 4ULL);
    CHECK_EQ(s.co[x], 3ULL);
    CHECK_EQ(s.co[a], 5ULL);
    CHECK_EQ(s.co[b], 5ULL);
}

// XNOR with asymmetric inputs, NOR and BUF:
//   p = AND(c, d): (CC0, CC1) = (2, 3);  q = OR(e, f): (3, 2)
//   parity 0 = min(2 + 3, 3 + 2) = 5;    parity 1 = min(2 + 2, 3 + 3) = 4
//   y = XNOR(p, q): CC0 = parity1 + 1 = 5, CC1 = parity0 + 1 = 6
//   CO(p) = 0 + min(CC0(q), CC1(q)) + 1 = 3;  CO(c) = 3 + CC1(d) + 1 = 5
//   w = NOR(c, e): CC0 = min(1, 1) + 1 = 2, CC1 = 1 + 1 + 1 = 3
//   v = BUF(w):    CC0 = 3, CC1 = 4, CO(w) = CO(v) + 1 = 1
TEST(scoap_xnor_nor_buf) {
    const Netlist netlist = parseBenchString(
        "INPUT(c)\nINPUT(d)\nINPUT(e)\nINPUT(f)\nOUTPUT(y)\nOUTPUT(v)\n"
        "p = AND(c, d)\nq = OR(e, f)\ny = XNOR(p, q)\nw = NOR(c, e)\nv = BUFF(w)\n");
    const ScoapResult s = computeScoap(netlist);
    CHECK_EQ(s.cc0[netId(netlist, "y")], 5ULL);
    CHECK_EQ(s.cc1[netId(netlist, "y")], 6ULL);
    CHECK_EQ(s.co[netId(netlist, "p")], 3ULL);
    CHECK_EQ(s.co[netId(netlist, "q")], 3ULL);
    CHECK_EQ(s.cc0[netId(netlist, "w")], 2ULL);
    CHECK_EQ(s.cc1[netId(netlist, "w")], 3ULL);
    CHECK_EQ(s.cc0[netId(netlist, "v")], 3ULL);
    CHECK_EQ(s.cc1[netId(netlist, "v")], 4ULL);
    CHECK_EQ(s.co[netId(netlist, "w")], 1ULL);
    // c is observable through p (cost 5) and through w (cost CO(w) + CC0(e) + 1 = 3).
    CHECK_EQ(s.co[netId(netlist, "c")], 3ULL);
}

TEST(scoap_marks_dangling_logic_unobservable) {
    const Netlist netlist = parseBenchString("INPUT(a)\nINPUT(b)\nOUTPUT(y)\ny = AND(a, b)\ndead = NOT(b)\n");
    const ScoapResult s = computeScoap(netlist);
    CHECK(s.co[netId(netlist, "dead")] == kInfiniteCost);
    CHECK_EQ(s.co[netId(netlist, "b")], 2ULL);  // still observable through y
}

TEST(scoap_costs_saturate_instead_of_overflowing) {
    CHECK_EQ(addCost(2, 3), 5ULL);
    CHECK(addCost(kInfiniteCost, 1) == kInfiniteCost);
    CHECK(addCost(kInfiniteCost - 1, 5) == kInfiniteCost);
    CHECK(addCost(1, kInfiniteCost) == kInfiniteCost);
}
