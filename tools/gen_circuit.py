#!/usr/bin/env python3
"""gen_circuit.py - random combinational .bench circuits for TrojanScope testing.

Builds a layered random circuit of N gates (reproducible from --seed) and can
optionally inject a rare hardware-trojan trigger, so that performance runs also
check that the detector still finds the trigger in a large netlist.

Examples:
    python3 tools/gen_circuit.py --gates 10000 --seed 42 -o build/rand_10k.bench
    python3 tools/gen_circuit.py --gates 100000 --seed 42 --trojan 10 -o build/rand_100k.bench

Part of TrojanScope (Gana Waleed). Python 3 standard library only.
"""
import argparse
import math
import random
import sys

# Gate mix (relative weights). NOT/BUFF have one input, the rest 2-4.
SINGLE_INPUT_MIX = [("NOT", 8), ("BUFF", 6)]
MULTI_INPUT_MIX = [("NAND", 24), ("NOR", 18), ("XOR", 14), ("XNOR", 10), ("AND", 10), ("OR", 10)]
SINGLE_INPUT_SHARE = 14 / 100
FANIN_MIX = [(2, 70), (3, 25), (4, 5)]

# Purely random gate types make deep logic drift to near-constant nets (a
# chain of ANDs/NORs quickly becomes 0 almost always), which real designs do
# not do: most of their nets toggle. So the generator keeps an estimate of
# P(net = 1) (independence assumption) and picks a gate type whose output stays
# in BALANCED_RANGE. A small share of gates ignores this rule, so the circuits
# still contain some naturally rare logic - realistic false positives.
BALANCED_RANGE = (0.2, 0.8)
UNCONSTRAINED_SHARE = 0.03
# Extra fan-ins come from the last few levels, so most wires are short, like
# in real logic, with some longer reconvergent paths.
WINDOW_LEVELS = 4


def weighted_choice(rng, table):
    total = sum(weight for _, weight in table)
    pick = rng.uniform(0, total)
    for value, weight in table:
        pick -= weight
        if pick <= 0:
            return value
    return table[-1][0]


def output_probability(gate_type, probabilities):
    """P(output = 1) for independent inputs (same formulas as probability.cpp)."""
    all_ones = math.prod(probabilities)
    all_zeros = math.prod(1 - p for p in probabilities)
    xor_one = (1 - math.prod(1 - 2 * p for p in probabilities)) / 2
    return {"AND": all_ones, "NAND": 1 - all_ones, "OR": 1 - all_zeros, "NOR": all_zeros,
            "XOR": xor_one, "XNOR": 1 - xor_one, "NOT": 1 - probabilities[0],
            "BUFF": probabilities[0]}[gate_type]


def split_evenly(total, parts):
    """Gates per level: total spread over 'parts' levels as evenly as possible."""
    base, extra = divmod(total, parts)
    return [base + (1 if i < extra else 0) for i in range(parts)]


class RandomCircuit:
    def __init__(self, rng):
        self.rng = rng
        self.inputs = []
        self.gates = []          # list of (name, gate type, [fanin names])
        self.readers = {}        # net name -> number of gates reading it
        self.probability = {}    # net name -> estimated P(net = 1)
        self.next_id = 0

    def new_name(self):
        name = f"g{self.next_id}"
        self.next_id += 1
        return name

    def add_gate(self, gate_type, fanins, name=None):
        name = name or self.new_name()
        self.gates.append((name, gate_type, fanins))
        self.readers.setdefault(name, 0)
        self.probability[name] = output_probability(gate_type, [self.probability[n] for n in fanins])
        for net in fanins:
            self.readers[net] += 1
        return name

    def choose_type(self, fanins):
        """A multi-input gate type, preferring ones that keep the output balanced."""
        if self.rng.random() < UNCONSTRAINED_SHARE:
            return weighted_choice(self.rng, MULTI_INPUT_MIX)
        probabilities = [self.probability[n] for n in fanins]
        low, high = BALANCED_RANGE
        balanced = [(t, w) for t, w in MULTI_INPUT_MIX
                    if low <= output_probability(t, probabilities) <= high]
        if balanced:
            return weighted_choice(self.rng, balanced)
        return min((t for t, _ in MULTI_INPUT_MIX),
                   key=lambda t: abs(output_probability(t, probabilities) - 0.5))

    def take_unread(self, pool):
        """Pops a random net nobody reads yet (lazy deletion), or None."""
        while pool:
            index = self.rng.randrange(len(pool))
            pool[index], pool[-1] = pool[-1], pool[index]
            net = pool.pop()
            if self.readers[net] == 0:
                return net
        return None

    def build(self, gate_count, input_count, depth):
        self.inputs = [f"i{k}" for k in range(input_count)]
        for name in self.inputs:
            self.readers[name] = 0
            self.probability[name] = 0.5
        levels = [list(self.inputs)]
        pool = list(self.inputs)  # candidates that are not read by any gate yet
        for level, count in enumerate(split_evenly(gate_count, depth), start=1):
            previous = levels[level - 1]
            unread_previous = [n for n in previous if self.readers[n] == 0]
            self.rng.shuffle(unread_previous)
            window = [n for lvl in levels[max(0, level - WINDOW_LEVELS):level] for n in lvl]
            new_level = []
            for _ in range(count):
                single = self.rng.random() < SINGLE_INPUT_SHARE
                fanin_count = 1 if single else weighted_choice(self.rng, FANIN_MIX)
                # One fan-in from the previous level puts the gate exactly on 'level'.
                first = unread_previous.pop() if unread_previous else self.rng.choice(previous)
                fanins = [first]
                while len(fanins) < fanin_count:
                    candidate = self.take_unread(pool) if self.rng.random() < 0.5 else None
                    if candidate is None:
                        candidate = self.rng.choice(window)
                    if candidate in fanins:
                        if self.readers[candidate] == 0:
                            pool.append(candidate)  # give it back for a later gate
                        continue
                    fanins.append(candidate)
                gate_type = (weighted_choice(self.rng, SINGLE_INPUT_MIX) if single
                             else self.choose_type(fanins))
                new_level.append(self.add_gate(gate_type, fanins))
            levels.append(new_level)
            pool.extend(new_level)

    def outputs(self):
        # Every gate output nobody reads becomes a primary output, so no logic is dead.
        return [name for name, _, _ in self.gates if self.readers[name] == 0]

    def inject_trojan(self, width):
        """AND-tree trigger over 'width' random inputs (random polarity), XORed
        into one output. Activation probability is exactly 2**-width."""
        chosen = self.rng.sample(self.inputs, width)
        literals = []
        activation = []
        for net in chosen:
            if self.rng.random() < 0.5:
                literals.append(self.add_gate("NOT", [net]))
                activation.append(f"{net}=0")
            else:
                literals.append(net)
                activation.append(f"{net}=1")
        layer = literals
        while len(layer) > 1:
            paired = [self.add_gate("AND", [layer[i], layer[i + 1]]) for i in range(0, len(layer) - 1, 2)]
            if len(layer) % 2:
                paired.append(layer[-1])
            layer = paired
        trigger = layer[0]
        # Payload: rename the gate that drives a victim output (nobody reads
        # it, so renaming is safe) and drive the output through an XOR instead.
        victim = self.rng.choice([o for o in self.outputs() if o != trigger])
        index = next(i for i, gate in enumerate(self.gates) if gate[0] == victim)
        _, gate_type, fanins = self.gates[index]
        renamed = self.new_name()
        self.gates[index] = (renamed, gate_type, fanins)
        self.readers[renamed] = 1
        self.probability[renamed] = self.probability[victim]
        self.gates.append((victim, "XOR", [renamed, trigger]))
        self.readers[trigger] += 1
        return trigger, victim, activation

    def write(self, out, header_lines):
        for line in header_lines:
            out.write(f"# {line}\n")
        out.write("\n")
        for name in self.inputs:
            out.write(f"INPUT({name})\n")
        out.write("\n")
        for name in self.outputs():
            out.write(f"OUTPUT({name})\n")
        out.write("\n")
        for name, gate_type, fanins in self.gates:
            out.write(f"{name} = {gate_type}({', '.join(fanins)})\n")


def main():
    parser = argparse.ArgumentParser(description="Generate a random combinational .bench circuit.")
    parser.add_argument("--gates", type=int, required=True, help="number of functional gates")
    parser.add_argument("--inputs", type=int, help="primary inputs (default: max(8, gates/20))")
    parser.add_argument("--depth", type=int, help="logic levels (default: about 4*log2(gates))")
    parser.add_argument("--seed", type=int, default=1, help="random seed (default 1)")
    parser.add_argument("--trojan", type=int, metavar="K", default=0,
                        help="inject a trigger over K inputs (probability 2^-K) XORed into one output")
    parser.add_argument("-o", "--output", help="output file (default: stdout)")
    args = parser.parse_args()

    if args.gates < 1:
        parser.error("--gates must be at least 1")
    inputs = args.inputs or max(8, args.gates // 20)
    depth = args.depth or max(6, round(4 * math.log2(max(2, args.gates))))
    depth = min(depth, args.gates)
    if args.trojan and not 2 <= args.trojan <= inputs:
        parser.error("--trojan K needs 2 <= K <= number of inputs")

    circuit = RandomCircuit(random.Random(args.seed))
    circuit.build(args.gates, inputs, depth)
    header = [
        "Random combinational circuit generated by tools/gen_circuit.py (TrojanScope)",
        f"gates={args.gates} inputs={inputs} target_depth={depth} seed={args.seed}",
    ]
    if args.trojan:
        trigger, victim, activation = circuit.inject_trojan(args.trojan)
        header.append(f"trojan: trigger={trigger} payload={victim} width={args.trojan} "
                      f"probability=2^-{args.trojan}")
        header.append("trojan activation: " + " ".join(activation))

    if args.output:
        with open(args.output, "w", encoding="utf-8") as out:
            circuit.write(out, header)
    else:
        circuit.write(sys.stdout, header)
    print(f"generated {len(circuit.gates)} gates, {len(circuit.inputs)} inputs, "
          f"{len(circuit.outputs())} outputs", file=sys.stderr)


if __name__ == "__main__":
    main()
