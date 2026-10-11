// circuit_layout.h - coordinates for drawing the circuit as a layered diagram.
//
// This is a simplified Sugiyama-style layout, the classic method for drawing
// directed acyclic graphs:
//   1. layer assignment: column = logic level (inputs left, deepest gates right);
//   2. crossing reduction: a few barycenter sweeps - each node moves towards the
//      average position of its neighbours in the previous column;
//   3. coordinates: fixed column pitch, columns centered vertically.
// Primary/pseudo outputs get one extra column of output pins on the far right.
#ifndef TROJANSCOPE_CIRCUIT_LAYOUT_H
#define TROJANSCOPE_CIRCUIT_LAYOUT_H

#include <vector>

#include "netlist.h"

namespace trojanscope {

struct CircuitLayout {
    static constexpr double kNodeWidth = 84.0;
    static constexpr double kNodeHeight = 34.0;
    static constexpr double kPinWidth = 70.0;
    static constexpr double kPinHeight = 22.0;
    static constexpr double kHeaderHeight = 34.0;  // room for column labels and badges

    std::vector<double> x;           // per NetId: left edge of the node box
    std::vector<double> y;           // per NetId: top edge of the node box
    std::vector<int> column;         // per NetId: column index (= logic level)
    std::vector<double> columnX;     // left edge of every column, pins column last
    std::vector<double> outputPinY;  // per Netlist::outputs() entry: top edge of its pin
    double outputPinX = 0.0;
    double width = 0.0;
    double height = 0.0;
};

CircuitLayout computeLayout(const Netlist& netlist);

}  // namespace trojanscope

#endif  // TROJANSCOPE_CIRCUIT_LAYOUT_H
