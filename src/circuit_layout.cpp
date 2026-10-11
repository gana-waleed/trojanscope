// circuit_layout.cpp - layered layout with barycenter crossing reduction.
#include "circuit_layout.h"

#include <algorithm>
#include <numeric>
#include <utility>

namespace trojanscope {
namespace {

constexpr double kMargin = 24.0;
constexpr double kGapX = 36.0;   // horizontal room for the edge curves
constexpr double kGapY = 14.0;
constexpr int kSweeps = 4;       // more sweeps rarely help on small circuits

using Columns = std::vector<std::vector<NetId>>;

// Position of every net inside its column, scaled to (0, 1) so columns of
// different heights can be compared when computing barycenters.
void updatePositions(const std::vector<NetId>& column, std::vector<double>& position) {
    for (std::size_t i = 0; i < column.size(); ++i) {
        position[column[i]] = (static_cast<double>(i) + 0.5) / static_cast<double>(column.size());
    }
}

// Reorders one column by the average position of each node's neighbours
// (fanins on a left-to-right sweep, fanouts on a right-to-left sweep). Nodes
// without neighbours on that side keep their current position as their key.
void sortByBarycenter(std::vector<NetId>& column, std::vector<double>& position, const Netlist& netlist,
                      bool useFanin) {
    std::vector<std::pair<double, NetId>> keyed;
    keyed.reserve(column.size());
    for (NetId id : column) {
        const std::vector<NetId>& neighbours = useFanin ? netlist.net(id).fanin : netlist.net(id).fanout;
        double key = position[id];
        if (!neighbours.empty()) {
            double sum = 0.0;
            for (NetId other : neighbours) {
                sum += position[other];
            }
            key = sum / static_cast<double>(neighbours.size());
        }
        keyed.emplace_back(key, id);
    }
    std::stable_sort(keyed.begin(), keyed.end(),
                     [](const auto& a, const auto& b) { return a.first < b.first; });
    for (std::size_t i = 0; i < column.size(); ++i) {
        column[i] = keyed[i].second;
    }
    updatePositions(column, position);
}

}  // namespace

CircuitLayout computeLayout(const Netlist& netlist) {
    const std::size_t columnCount = static_cast<std::size_t>(netlist.depth()) + 1;
    Columns columns(columnCount);
    for (NetId id = 0; id < netlist.netCount(); ++id) {
        columns[static_cast<std::size_t>(netlist.net(id).level)].push_back(id);
    }

    std::vector<double> position(netlist.netCount(), 0.0);
    for (const auto& column : columns) {
        updatePositions(column, position);
    }
    for (int sweep = 0; sweep < kSweeps; ++sweep) {
        for (std::size_t c = 1; c < columnCount; ++c) {
            sortByBarycenter(columns[c], position, netlist, /*useFanin=*/true);
        }
        for (std::size_t c = columnCount - 1; c-- > 0;) {
            sortByBarycenter(columns[c], position, netlist, /*useFanin=*/false);
        }
    }
    // A last left-to-right pass so gates settle next to their (now fixed) inputs.
    for (std::size_t c = 1; c < columnCount; ++c) {
        sortByBarycenter(columns[c], position, netlist, /*useFanin=*/true);
    }

    CircuitLayout layout;
    layout.x.assign(netlist.netCount(), 0.0);
    layout.y.assign(netlist.netCount(), 0.0);
    layout.column.assign(netlist.netCount(), 0);
    const double pitchX = CircuitLayout::kNodeWidth + kGapX;
    const double pitchY = CircuitLayout::kNodeHeight + kGapY;
    const double pinPitchY = CircuitLayout::kPinHeight + kGapY;

    std::size_t tallest = 0;
    for (const auto& column : columns) {
        tallest = std::max(tallest, column.size());
    }
    const double nodeArea = static_cast<double>(tallest) * pitchY;
    const double pinArea = static_cast<double>(netlist.outputs().size()) * pinPitchY;
    const double contentHeight = std::max(nodeArea, pinArea);
    const double top = kMargin + CircuitLayout::kHeaderHeight;

    for (std::size_t c = 0; c < columnCount; ++c) {
        const double columnLeft = kMargin + static_cast<double>(c) * pitchX;
        layout.columnX.push_back(columnLeft);
        const double offset = (contentHeight - static_cast<double>(columns[c].size()) * pitchY) / 2.0;
        for (std::size_t i = 0; i < columns[c].size(); ++i) {
            const NetId id = columns[c][i];
            layout.x[id] = columnLeft;
            layout.y[id] = top + offset + static_cast<double>(i) * pitchY;
            layout.column[id] = static_cast<int>(c);
        }
    }

    // Output pins: one per output, stacked in the order of their drivers'
    // vertical positions so the final edges do not cross each other.
    const std::vector<NetId>& outputs = netlist.outputs();
    std::vector<std::size_t> pinOrder(outputs.size());
    std::iota(pinOrder.begin(), pinOrder.end(), std::size_t{0});
    std::stable_sort(pinOrder.begin(), pinOrder.end(),
                     [&](std::size_t a, std::size_t b) { return layout.y[outputs[a]] < layout.y[outputs[b]]; });
    layout.outputPinX = kMargin + static_cast<double>(columnCount) * pitchX;
    layout.columnX.push_back(layout.outputPinX);
    layout.outputPinY.assign(outputs.size(), 0.0);
    const double pinOffset = (contentHeight - pinArea) / 2.0;
    for (std::size_t slot = 0; slot < pinOrder.size(); ++slot) {
        layout.outputPinY[pinOrder[slot]] = top + pinOffset + static_cast<double>(slot) * pinPitchY;
    }

    layout.width = layout.outputPinX + CircuitLayout::kPinWidth + kMargin;
    layout.height = top + contentHeight + kMargin;
    return layout;
}

}  // namespace trojanscope
