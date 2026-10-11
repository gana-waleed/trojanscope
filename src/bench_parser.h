// bench_parser.h - reader for the ISCAS ".bench" netlist format.
//
// Accepted lines (keywords and gate names are case-insensitive, net names are not):
//   INPUT(name)
//   OUTPUT(name)
//   name = GATE(in1, in2, ...)     GATE: AND OR NAND NOR XOR XNOR NOT BUF BUFF DFF
//   # comment (also allowed at the end of a line), blank lines
//
// DFF uses the full-scan assumption: "q = DFF(d)" turns q into a pseudo-primary
// input and d into a pseudo-primary output, which leaves a combinational circuit.
#ifndef TROJANSCOPE_BENCH_PARSER_H
#define TROJANSCOPE_BENCH_PARSER_H

#include <istream>
#include <string>

#include "netlist.h"

namespace trojanscope {

// All three throw NetlistError with a line number for malformed input.
Netlist parseBench(std::istream& input);
Netlist parseBenchString(const std::string& text);
Netlist parseBenchFile(const std::string& path);

}  // namespace trojanscope

#endif  // TROJANSCOPE_BENCH_PARSER_H
