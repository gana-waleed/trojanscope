// probability.h - analytical signal probability P(net = 1).
//
// Assumption: every input is 1 with probability 0.5, and the inputs of every
// gate are statistically independent. The second part is only exact for
// fanout-free circuits. With reconvergent fanout (one net reaching a gate along
// two paths, e.g. AND(a, NOT a)) the inputs are correlated and the estimate can
// be wrong: AND(a, NOT a) is never 1, but this method says 0.25. That is why
// TrojanScope trusts the Monte Carlo simulation for decisions and reports the
// analytical value only for comparison.
#ifndef TROJANSCOPE_PROBABILITY_H
#define TROJANSCOPE_PROBABILITY_H

#include <vector>

#include "netlist.h"

namespace trojanscope {

// Probability that a gate outputs 1, given independent input probabilities.
double gateProbability(GateType type, const std::vector<double>& inputProbabilities);

// One value per net (indexed by NetId); inputs are 0.5.
std::vector<double> analyticalProbabilities(const Netlist& netlist);

}  // namespace trojanscope

#endif  // TROJANSCOPE_PROBABILITY_H
