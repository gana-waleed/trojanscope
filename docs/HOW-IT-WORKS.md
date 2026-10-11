# How TrojanScope works: a learning guide

This guide explains the ideas behind TrojanScope, the maths it uses, and how the code is organised, at the depth needed to defend every design decision in a technical interview. Every number quoted here comes from a real run of the tool on the files in `samples/` (see `examples/`).

Contents

1. [The pipeline at a glance](#1-the-pipeline-at-a-glance)
2. [Hardware trojans](#2-hardware-trojans)
3. [The rare-net idea](#3-the-rare-net-idea)
4. [Signal probability and reconvergent fanout](#4-signal-probability-and-reconvergent-fanout)
5. [Bit-parallel simulation](#5-bit-parallel-simulation)
6. [SCOAP testability](#6-scoap-testability)
7. [The suspicion score](#7-the-suspicion-score)
8. [Trigger groups, payloads and activating vectors](#8-trigger-groups-payloads-and-activating-vectors)
9. [Code walkthrough, file by file](#9-code-walkthrough-file-by-file)
10. [How correctness is tested](#10-how-correctness-is-tested)
11. [Ten interview questions with strong answers](#11-ten-interview-questions-with-strong-answers)
12. [Further reading](#12-further-reading)

---

## 1. The pipeline at a glance

```
 .bench file
     |
     v
 bench_parser ----> Netlist (nets, fanin/fanout, levels, topological order)
                        |
        +---------------+-----------------+-------------------+
        v               v                 v                   |
  probability       simulator           scoap                 |
  (analytical P1)   (bit-parallel MC:   (CC0, CC1, CO)        |
                    P1, first-seen)                           |
        |               |                 |                   |
        +---------------+--------+--------+                   |
                                 v                            |
                             detector  (rarity, score, flag,  |
                                        groups, payload,      |
                                        activating vector)    |
                                 |                            |
                                 v                            v
              report writers: console | JSON | DOT | HTML (+ circuit_layout)
```

`analyzer.cpp` runs the middle stages in order and times each one, and `main.cpp` wires the command line to the pipeline.

---

## 2. Hardware trojans

### What they are

A hardware trojan is a malicious, intentional modification of an integrated circuit. Most consist of two parts:

- **Trigger**: logic that watches internal signals and fires only under a rare condition. Examples: a specific 32-bit value on a bus, a counter reaching 2^20, or a temperature threshold.
- **Payload**: logic that does the damage once the trigger fires. Examples: flipping an output bit (an XOR), forcing a signal to a constant (an AND or OR), leaking a key bit to a pin, or disabling the chip.

In `samples/adder4_trojan.bench` the trigger is `n27 = AND(n25, n26)`, which is 1 only for `a = 5, b = 10`. The payload is `s2 = XOR(n28, n27)`, which flips sum bit 2.

### Why they are a real threat model

Modern chips pass through many hands: third-party IP cores (3PIP), outsourced synthesis and physical design, and foundries in other countries. A small modification at any of these steps (a few gates in a design of millions) is practically impossible to see by inspection. Defenders are usually the **system integrator or chip owner**, who receives a netlist and wants evidence that it contains nothing extra. Often there is no "golden" trojan-free reference to compare against. TrojanScope works without a golden model: it only looks at the suspect netlist itself.

### Taxonomy (Tehranipoor & Koushanfar, 2010; Trust-Hub)

| Dimension | Examples |
|---|---|
| Insertion phase | specification, design (RTL/3PIP), fabrication, testing, assembly |
| Abstraction level | system, RTL, gate level, transistor, layout |
| Activation | always-on, or triggered: combinational (input/state pattern) or sequential (counter, sequence, time bomb); internal or external trigger |
| Effect (payload) | change functionality, leak information, denial of service, degrade performance or reliability |
| Location | processor, memory, I/O, power, clock network |

TrojanScope targets **gate-level, combinationally-triggered, functional trojans**. That is the class where "the trigger is a rare internal net" is a strong signal.

### Where TrojanScope sits among detection approaches

- **Destructive reverse engineering** (delayering and imaging the chip): accurate but slow, and it destroys the chip.
- **Side-channel fingerprinting** (power, delay): needs golden chips and is post-silicon.
- **Logic testing**, for example MERO: generates test vectors that drive rare nets to their rare values *N* times, hoping to activate the trigger.
- **Structural and functional netlist analysis** (pre-silicon, golden-free): FANCI (weakly-affecting inputs), UCI (unused circuit identification), and COTD (SCOAP-based clustering). **TrojanScope belongs here.** It combines a simulation-based rarity measure (like the MERO family) with SCOAP (like COTD).

---

## 3. The rare-net idea

A trigger must not fire during normal operation or during the designer's functional tests, or the trojan would be discovered. So some net in the trigger logic must take one of its values **very rarely** under ordinary inputs. If we estimate, for every net, how often it is 0 and how often it is 1, the trigger nets stand out:

```
rarity(n) = min( P(n = 1), P(n = 0) )        0 <= rarity <= 0.5
```

A perfectly balanced net has rarity 0.5. The adder trigger `n27` has rarity 1/256 ≈ 0.0039.

**Why the default threshold is 0.01.**

- Ordinary datapath and control logic seldom sits below 1%. In the clean `adder4.bench` the rarest net has rarity of about 0.25, and in `c17.bench` about 0.25 as well.
- Practical triggers must be far rarer than 1% to survive testing. 1/256 is already a weak trigger; real ones are often 2^-16 or rarer.
- With N = 1,000,000 vectors, the estimate of p has standard error `sqrt(p(1-p)/N)`. At p = 0.01 that is about 0.0001, so a net at the threshold is classified reliably. Statistical noise does not flip the decision.
- Lowering the threshold reduces false positives but misses weak triggers. Raising it (for example `--threshold 0.1`) catches partial trigger terms, as tested below, at the price of more legitimate logic being flagged. 0.01 is a conservative middle ground, and the value is configurable.

Flagging uses **rarity only**. Ranking also uses SCOAP (section 7).

---

## 4. Signal probability and reconvergent fanout

### Analytical propagation (`probability.cpp`)

Assume every primary input is 1 with probability 0.5 and that the inputs of each gate are independent. Then, in topological order:

| Gate | P(out = 1) |
|---|---|
| BUF | p |
| NOT | 1 - p |
| AND | ∏ p_i |
| NAND | 1 - ∏ p_i |
| OR | 1 - ∏ (1 - p_i) |
| NOR | ∏ (1 - p_i) |
| XOR | (1 - ∏ (1 - 2 p_i)) / 2 |
| XNOR | 1 - XOR |

*Where does the XOR formula come from?* Map each bit x to s = (-1)^x, so 0 becomes +1 and 1 becomes -1. XOR of bits becomes a product of signs. For independent inputs E[∏ s_i] = ∏ E[s_i], and E[s_i] = 1 - 2 p_i. Finally P(xor = 1) = (1 - E[∏ s_i]) / 2. For two inputs this gives the familiar p_a + p_b - 2 p_a p_b.

This costs O(gates) and needs no simulation. **But the independence assumption is false whenever two inputs of a gate depend on a common signal.** That situation is called reconvergent fanout.

### Reconvergent fanout

A net *fans out* to several gates, and those paths *reconverge* later at one gate. The inputs of that gate are then correlated.

- Extreme example (tested in `tests/test_probability.cpp`): `y = AND(a, NOT a)`. The analysis says 0.5 × 0.5 = 0.25, but y is **never** 1.
- Real example from the clean adder: `c1 = OR(g0, t0)` with `g0 = a0·b0` and `t0 = (a0 ⊕ b0)·cin`. Both terms depend on a0 and b0, and they can never be 1 at the same time. The analysis treats them as independent and predicts 1 - 0.75 × 0.75 = **0.4375**, while simulation measures **0.4994** (the exact value is 0.5). The error grows along the carry chain: for `cout` the analysis says **0.402** and simulation measures **0.499**. The tool prints this as "max gap 0.0975 at cout (reconvergent fanout)".

That is why **decisions use simulated probabilities**. The analytical value is still reported because the gap between the two is a free, visible indicator of reconvergence. There are exact methods (BDD-based probability), but their cost can blow up exponentially, while simulation scales linearly.

---

## 5. Bit-parallel simulation

### Packing 64 vectors into one word

Simulating one input vector at a time with `bool`s wastes the CPU: a 64-bit AND instruction could process 64 independent bits at once. So each net gets a `uint64_t`, and **bit k of every word belongs to test vector k**:

```
              bit:  ... 3 2 1 0        (4 of the 64 vectors shown)
a               =   ... 1 0 1 1
b               =   ... 1 1 0 1
AND(a, b)       =   ... 1 0 0 1        one machine instruction: a & b
XOR(a, b)       =   ... 0 1 1 0        a ^ b
NOT(a)          =   ... 0 1 0 0        ~a
```

Every gate is "combine the inputs with AND, OR or XOR, then optionally invert" (`gate_eval.h`). To simulate 64 random vectors, the simulator fills each input word with 64 random bits (one PRNG call), evaluates the gates in topological order, and adds `popcount(word)` (the number of 1 bits) to the net's ones-counter. After N vectors, `P(n = 1) ≈ ones[n] / N`.

### Blocks of 8 words

With one word per pass, a 100k-gate circuit is **memory-bound**. Each fanin lookup fetches a 64-byte cache line but uses only 8 bytes of it. TrojanScope stores **8 consecutive words per net** (64 bytes, one cache line), so one lookup serves 512 vectors. Measured simulation time on the 100,017-gate benchmark with 1M vectors on the development VM:

| Words per pass | 1 | 4 | **8** | 16 |
|---|---|---|---|---|
| Simulation time | 21-22 s | 8.7-9.1 s | **7.3-7.4 s** | 8.9-10.2 s |

Sixteen words is slower again, most likely because the per-pass working set doubles (100k nets × 128 bytes ≈ 12.8 MB) and fits the caches worse. That explanation is a hypothesis; the timings are measured.

### Details that matter

- **Partial words.** For 100 vectors, the second word holds only 36 real vectors. Gates such as NOT still set the other 28 bits, so counts use a validity mask (`validBitsMask`). A test checks that an always-1 net counts exactly 100.
- **PRNG.** The generator is xoshiro256\*\*, seeded through SplitMix64 (the authors' recommendation). It is fast, has 256 bits of state, passes standard statistical tests, and is reproducible from `--seed`. The tests check it against published reference outputs.
- **Popcount.** C++17 has no `std::popcount`. Without the POPCNT instruction, GCC's builtin becomes a library call, so the code uses inline SWAR (add bits in pairs, then nibbles, then bytes). It measured 7.3 s against 11.6-12.4 s for the builtin.
- **Exhaustive mode.** For up to 24 inputs, all 2^n vectors are enumerated. Vector v gives input i the value of bit i of v. Inside a word, inputs 0 to 5 use the constant patterns `0xAAAA...`, `0xCCCC...`, `0xF0F0...`, `0xFF00...`, `0xFFFF0000...` and `0xFFFFFFFF00000000`. Inputs 6 and up are constant within a word and follow the word index. The resulting probabilities are exact (for example P(n27) = 2/512 = 1/256).
- **Remembering a witness for free.** During simulation, each net stores only the index of the first vector in which it was 1 and the first in which it was 0. If a net is flagged, its activating input vector is rebuilt afterwards by **replaying the PRNG** from the seed up to that vector (`recoverInputVectors`). The hot loop stores nothing extra.

**Cost:** O(gates × vectors / 64) time and O(nets × 8 words) memory. On the cloud VM this measured 13.8 to 23.4 billion gate evaluations per second (`examples/benchmark.txt`).

---

## 6. SCOAP testability

SCOAP (Sandia Controllability/Observability Analysis Program, Goldstein 1979) gives every net three integers. Higher means harder.

- **CC0(n), CC1(n)**: combinational controllability, roughly the number of signal assignments needed to force n to 0 or 1 from the inputs.
- **CO(n)**: combinational observability, roughly the number of assignments needed to propagate a change on n to an output.

### Rules

Primary inputs: CC0 = CC1 = 1. Outputs: CO = 0. Each gate adds 1 for itself.

| Gate | CC0(out) | CC1(out) | CO(input i) |
|---|---|---|---|
| AND | min CC0(in) + 1 | Σ CC1(in) + 1 | CO(out) + Σ_{j≠i} CC1(in_j) + 1 |
| NAND | Σ CC1(in) + 1 | min CC0(in) + 1 | same as AND |
| OR | Σ CC0(in) + 1 | min CC1(in) + 1 | CO(out) + Σ_{j≠i} CC0(in_j) + 1 |
| NOR | min CC1(in) + 1 | Σ CC0(in) + 1 | same as OR |
| NOT | CC1(in) + 1 | CC0(in) + 1 | CO(out) + 1 |
| BUF | CC0(in) + 1 | CC1(in) + 1 | CO(out) + 1 |
| XOR | cheapest even parity + 1 | cheapest odd parity + 1 | CO(out) + Σ_{j≠i} min(CC0, CC1)(in_j) + 1 |
| XNOR | cheapest odd parity + 1 | cheapest even parity + 1 | same as XOR |

The intuition is simple. "min" means one input with the *controlling* value is enough (a single 0 forces an AND to 0). "Σ" means every input needs the *non-controlling* value. To observe input i through an AND, every other input must be 1 so that i alone decides the output. For a fanout stem (a net read by several gates), CO is the **minimum** over the branches, because one observable path is enough.

For n-input XOR, the code folds the inputs one at a time, keeping the cheapest way to make the running parity 0 and the cheapest way to make it 1 (`xorParityCost`).

Controllability is computed in topological order and observability in reverse topological order. When a gate is visited in reverse order, all its readers have already been processed, so its CO is final. Values use 64-bit integers that **saturate** at "infinity", because sums along reconvergent paths grow very fast in deep logic. In the 100k-gate benchmark, the largest CC value is about 5.2 × 10^11. A net with no path to an output gets CO = ∞ (unobservable, which means dead logic).

### Worked example (also a unit test)

```
INPUT(a) INPUT(b) INPUT(c)  OUTPUT(y)
n1 = AND(a, b)
y  = OR(n1, c)
```

| Net | CC0 | CC1 | CO |
|---|---|---|---|
| a, b, c | 1 | 1 | a: CO(n1) + CC1(b) + 1 = **4**; c: CO(y) + CC0(n1) + 1 = **3** |
| n1 = AND(a,b) | min(1,1) + 1 = **2** | 1 + 1 + 1 = **3** | CO(y) + CC0(c) + 1 = **2** |
| y = OR(n1,c) | 2 + 1 + 1 = **4** | min(3,1) + 1 = **2** | **0** (output) |

### The trojan in SCOAP terms (real tool output)

- `n21 = NOT(a1)`: CC1 = CC0(a1) + 1 = 2.
- `n25 = AND(a0, n21, a2, n22)`: CC1 = 1 + 2 + 1 + 2 + 1 = **7**, CC0 = 1 + 1 = 2.
- `n26`: the same, CC1 = **7**.
- `n27 = AND(n25, n26)`: CC1 = 7 + 7 + 1 = **15**, the hardest-to-control value in the whole circuit. CC0 = min(2, 2) + 1 = **3**.
- CO(n27) = CO(s2) + min(CC0, CC1)(n28) + 1 = 0 + 8 + 1 = **9**.

SCOAP agrees with simulation here, but SCOAP is purely structural. It works without simulation and can be fooled by structure, which is why the score treats it as secondary evidence.

---

## 7. The suspicion score

```
rarityBits  = log2( 0.5 / max(rarity, 1/N) )
controlTerm = log2(1 + CC_rare) / max over gate nets of log2(1 + CC_rare)
observeTerm = log2(1 + CO)      / max over gate nets of log2(1 + CO)     (1 if unobservable)
score       = rarityBits × (1 + 0.5 × controlTerm + 0.5 × observeTerm)
```

CC_rare is CC1 if the net's rare value is 1, otherwise CC0.

**Why this shape.**

- `rarityBits` is information content measured relative to a fair coin. It is 0 for a balanced net and grows by 1 each time the rare value becomes twice as rare. A net that is 1 in 1/256 of vectors scores 7 bits. Logarithms make the score proportional to "how many independent conditions must line up", which is exactly how AND-tree triggers are built.
- `max(rarity, 1/N)`: a net never seen at its rare value has measured rarity 0. All we really know is "rarer than about 1/N", so the score is floored there instead of becoming infinite.
- SCOAP enters **multiplicatively**, as a factor in [1, 2]. Testability can at most double the simulation evidence and can never create suspicion on its own: a deep but perfectly balanced net still scores 0. With an additive formula, deep normal logic would outrank genuinely rare nets.
- Logarithmic normalisation is used because SCOAP values span orders of magnitude (from 2 to millions). Dividing by the circuit's own maximum makes the terms comparable across circuits.
- The weights of 0.5 are a judgement call, not a fitted value. They are exposed in the JSON report and set in `DetectionSettings`.

**Worked example, `n27` (real values from `examples/adder4_trojan.json`):**

```
rarity      = 0.003864               -> rarityBits  = log2(0.5 / 0.003864) = 7.016
CC1 = 15, the circuit maximum         -> controlTerm = log2(16) / log2(16)  = 1.000
CO  = 9, circuit max CO = 22          -> observeTerm = log2(10) / log2(23)  = 0.734
score = 7.016 × (1 + 0.5 × 1.000 + 0.5 × 0.734) = 7.016 × 1.867 = 13.10
```

The next suspects are the partial trigger terms `n25` and `n26`, with scores of 5.53 and 5.50 and rarity 0.062 (exact value 1/16). They sit far below the trigger, but well above the ordinary AND gates of the adder, which score 1.54 to 1.80.

---

## 8. Trigger groups, payloads and activating vectors

**Grouping (`findFlaggedRegions`).** Take only the flagged nets and treat wires between two flagged nets as undirected edges. Each connected component is one candidate trigger region. Seeds are visited in ranking order, so group 1 contains the most suspicious net. With `--threshold 0.1` on the trojan adder, `n25`, `n26` and `n27` are all flagged and form **one** group (a unit test checks this). Two independent rare regions in one circuit form two groups (also tested).

**Trigger net.** This is the member with no reader inside the group, the region's downstream end. If there are several, the rarest and then the deepest is chosen.

**Payload (`sortPayloadCandidates`).** Merge gates are gates outside the group that read a group member: the places where the rare signal meets the rest of the circuit. They are ranked by:

1. whether the gate also reads functional (non-group) signals, because a payload must combine the trigger with real data to corrupt it;
2. whether it can reach an output (finite CO), because otherwise the corruption is invisible;
3. whether it is an XOR or XNOR, the textbook bit-flip payload (tested: a trigger feeding both an OR and an XOR yields the XOR);
4. lowest CO, meaning closest to an output.

The report also lists the outputs reachable from the payload ("reaches 1 output: s2").

**Activating vector.** For the trigger net, the simulator remembered the first vector index in which it took its rare value. `recoverInputVectors` replays the seeded PRNG to rebuild that vector, and the report lists the values of the inputs in the trigger's fan-in cone (the other inputs are don't-care). For the adder this gives `a0=1 a1=0 a2=1 a3=0 b0=0 b1=1 b2=0 b3=1`, which is exactly a = 5, b = 10. A test re-simulates the recovered vector with the scalar reference simulator and checks that it really fires the trigger.

---

## 9. Code walkthrough, file by file

The files are listed in pipeline order. Every header explains *why* the module exists, and the comments explain decisions rather than restating the code.

| File | Responsibility | Key points to explain |
|---|---|---|
| `src/netlist.h/.cpp` | `Net`, `Netlist`, `NetlistError`, levelization | One net = one driver, so gates and nets share `NetId` and per-net results are plain arrays. `finalize()` derives fanout from fanin (they can never disagree). Kahn's algorithm gives the topological order and levels. A cycle is reported by walking backwards through unplaced fanins until a node repeats; the loop is rotated to start at its earliest-defined gate. |
| `src/bench_parser.h/.cpp` | `.bench` reader | Phase 1 checks each line on its own (syntax, gate type, fan-in). Phase 2 builds the netlist, because nets can be used before they are defined. DFFs are cut open (full scan). Errors carry an `ErrorKind` and a line number. |
| `src/gate_eval.h/.cpp` | Gate functions | `evaluateGateWords<Width>`: combine with AND/OR/XOR, then XOR with all ones to invert. It is templated so the inner loops unroll. `evaluateBit` is an independent counting-based reference used by the tests. |
| `src/random.h` | SplitMix64, xoshiro256\*\* | Seeding, reproducibility, and published test vectors. |
| `src/bit_utils.h` | popcount, count-trailing-zeros | Builtins when POPCNT exists, inline SWAR otherwise (measured faster). |
| `src/probability.h/.cpp` | Analytical P1 | Topological propagation and the XOR sign trick. The header documents the reconvergence limitation. |
| `src/simulator.h/.cpp` | Bit-parallel simulation | `CompiledCircuit` (CSR arrays), `propagate`, blocks of 8 words, validity masks, first-seen indices, exhaustive packing, and witness replay. |
| `src/stopwatch.h` | Timing | Uses `steady_clock` because it never jumps backwards. |
| `src/scoap.h/.cpp` | CC0, CC1, CO | Forward controllability and backward observability, saturating addition, XOR parity folding, minimum over fanout stems. |
| `src/detector.h/.cpp` | Score, flag, rank, group, payload, witness | The formulas from sections 7 and 8. Expensive per-group work (fan-in cones, witnesses) is limited to the top 20 groups. |
| `src/analyzer.h/.cpp` | Runs the pipeline | Per-stage timings and summary statistics (never-0/1 nets, unobservable nets, analytical-vs-simulated gap). |
| `src/text_format.h/.cpp` | Escaping and formatting | Separate HTML, DOT and JSON escaping (names are untrusted input), number formats, and `TextTable` for aligned console output. |
| `src/json_writer.h/.cpp` | Streaming JSON | Tracks commas and indentation. Distinct method names (`integer`, `number`, ...) avoid ambiguous overloads. NaN and infinity are written as `null`. |
| `src/report.h`, `report_common.cpp` | Shared report helpers | Suspicion classes (flagged / watch / normal), gate expressions, witness text, pluralisation. |
| `src/report_console.cpp`, `report_json.cpp`, `report_dot.cpp` | Output formats | Console summary, full JSON, and a Graphviz file with colour by suspicion. |
| `src/circuit_layout.h/.cpp` | Layered drawing layout | Simplified Sugiyama method: columns = logic levels, barycenter sweeps to reduce edge crossings, centred columns, and an extra column of output pins. |
| `src/report_html.cpp` | Self-contained HTML | Inline CSS with light and dark variables, inline SVG with Bézier edges, native `<title>` tooltips, no JavaScript, and a 400-gate drawing limit. |
| `src/cli.h/.cpp`, `src/main.cpp` | Command line | Testable parsing (`--opt v` and `--opt=v`), strict number validation, and exit codes 0/1/2. |
| `tests/` | Test harness and tests | A `TEST` macro registers functions through static objects; the registry is a function-local static, which avoids the static initialisation order fiasco. |
| `tools/gen_circuit.py` | Random circuits | Layered generation; keeps an estimate of each net's probability so outputs stay balanced (purely random gates drift to constants); optional trigger injection. |
| `tools/benchmark.py` | Benchmark | Runs the real binary, takes the median of 3 runs, and reads timings from the JSON. |

---

## 10. How correctness is tested

`make test` runs 62 unit tests (403 checks) and a 17-check CLI smoke test. `make asan` repeats everything under AddressSanitizer and UndefinedBehaviorSanitizer.

- **Two independent simulators.** The bit-parallel simulator (blocks of 8 words, exhaustive packing) is compared bit for bit, for every net and every input pattern, with a one-vector-at-a-time `evaluateBit` simulator on c17, adder4, adder4_trojan and s27.
- **Functional ground truth.** adder4 really computes a + b + cin for all 512 inputs, and adder4_trojan is wrong for exactly 2 of them (5 + 10 with cin = 0 and cin = 1).
- **Statistics.** Monte Carlo probabilities with 1M vectors stay within 0.005 of the exact (exhaustive) values. That is a 10-sigma bound, so a failure means a bug, not bad luck.
- **Hand-checked SCOAP** on three small circuits covering AND, OR, NAND, NOR, NOT, BUF, XOR, XNOR, fanout stems and unobservable logic.
- **Reference vectors** for SplitMix64 and xoshiro256\*\* from the published C implementations.
- **Detection end to end.** The trojan is flagged and ranked #1, with payload `s2` and the exact activating vector. The clean adder, c17 and s27 have **no** flagged nets at the default threshold. Grouping, payload preference, constant nets and threshold behaviour are each tested on crafted circuits.
- **Parser errors.** Every error kind is tested, with its line number.
- **Reports.** JSON is structurally valid (and `make examples` also validates it with Python's `json.tool`). The HTML contains no scripts or external resources, hostile names such as `<b>bold</b>` are escaped in HTML, DOT and JSON, and circuits above 400 gates skip the drawing.

---

## 11. Ten interview questions with strong answers

**1. "What is a hardware trojan, and why can't normal testing find it?"**
It is a malicious modification of a chip, made up of a trigger that recognises a rare condition and a payload that does the damage. Functional testing checks the specified behaviour for a limited set of vectors. A trigger that fires for 1 input combination out of 2^32 will essentially never be hit by those tests, and manufacturing tests (stuck-at ATPG) target defects, not intent. That is why you analyse the *structure and statistics* of the netlist instead of only its specified function.

**2. "Why is rarity a good signal, and how did you choose 0.01?"**
To stay hidden, the trigger has to be inactive almost all the time, so at least one of its nets is extremely biased. Normal logic needs to toggle to do useful work: in the clean adder the rarest net has rarity of about 0.25. I chose 1% as a conservative threshold. Real triggers are far below it (1/256 in my sample, often 2^-16 or less in the literature), ordinary logic is mostly far above it, and with 1M vectors the standard error at p = 0.01 is about 0.0001, so the decision is statistically stable. The threshold is a parameter, and at 0.1 the tool also catches the partial trigger terms.

**3. "Explain your simulator. Why 64 bits, and why blocks of 8 words?"**
Each net holds a 64-bit word whose bit k is its value in vector k, so `a & b` evaluates an AND gate for 64 vectors in one instruction. Gates are evaluated in topological order from contiguous CSR arrays, and popcount on each word counts the 1s. On large circuits the bottleneck was memory, not arithmetic: one fanin lookup fetched a 64-byte cache line to use 8 bytes. Storing 8 words per net (exactly 64 bytes) made each lookup serve 512 vectors. On the 100k-gate benchmark, simulation time fell from about 21 s to 7.3 s; I also measured 4 and 16 words, and both were slower. The total cost is O(gates × vectors / 64).

**4. "What is reconvergent fanout, and how does it affect you?"**
It happens when one signal reaches the same gate along two different paths, so that gate's inputs are correlated. Probability propagation assumes independence and goes wrong: AND(a, NOT a) is analytically 0.25 but really 0, and in my adder the carry-out is predicted at 0.40 but measured at 0.50. So I make every decision from simulation, which is exact up to sampling noise, and I report the analytical gap as a reconvergence indicator. Exact symbolic methods such as BDDs exist, but their cost can explode exponentially.

**5. "Explain SCOAP. What is CC1 of a 3-input AND of primary inputs?"**
SCOAP estimates how hard it is to set a net to 0 or 1 (CC0, CC1) and to observe it at an output (CO), counting roughly one unit per signal assignment and per gate level. For an AND, CC1 needs all inputs at 1, so 1 + 1 + 1 + 1 = 4. CC0 needs just one 0, so min(1, 1, 1) + 1 = 2. Observability goes backwards: to see one input of an AND, all the other inputs must be 1, and for a fanout stem you take the cheapest branch. It is linear time and needs no vectors, but it is a heuristic.

**6. "How do you combine rarity and SCOAP? Why that formula?"**
The score is `log2(0.5 / rarity) × (1 + 0.5·control + 0.5·observe)`. The first factor is "bits of rarity": 0 for a balanced net, plus 1 per halving, which matches how AND-tree triggers multiply probabilities. SCOAP terms are log-scaled and normalised to [0, 1] within the circuit, and they enter as a multiplier between 1 and 2. So structure can amplify simulation evidence but never create it: deep, hard-to-observe but balanced logic scores 0. Flagging itself uses rarity only, which keeps the decision explainable. The 0.5 weights are a judgement call, documented and configurable in code.

**7. "How do you identify the payload?"**
Connected flagged nets form a trigger region. The payload must be where that rare region touches normal logic, so I look at gates outside the region that read a region member. I prefer gates that also take functional signals (so they can corrupt real data), that can reach an output, and that are XOR/XNOR (bit flip), with the lowest observability cost first. In the adder this gives `s2 = XOR(n28, n27)`. I also replay the PRNG to recover the exact activating vector, a = 5, b = 10, which an engineer can use as a directed test to confirm the trojan.

**8. "How would an attacker evade your tool? What are the false positives?"**
Evasion: split the trigger condition across many nets that are each not rare (DeTrust-style implicit triggers), use sequential triggers such as counters or sequences (full scan makes these look harmless), make the trigger depend on a rare *external* condition that random vectors cover well, or use parametric trojans that change timing or leakage rather than logic. False positives come from legitimate rare logic: wide decoders, comparators against constants, error and reset paths, and redundant logic. On my 100k-gate random benchmark, 5 of 7 flagged nets were natural. So the tool is a triage step that ranks where a human or a formal tool should look, not a verdict.

**9. "How do you handle flip-flops?"**
With the full-scan assumption that DFT tools use: every DFF is cut, its Q becomes a pseudo-primary input (controllable through the scan chain), and its D becomes a pseudo-primary output (observable). That turns the design into a combinational circuit, so the same analysis applies, which is why s27's feedback loops are not reported as cycles. The cost is that state is treated as uniformly random, so a counter-based time bomb looks innocent. Sequential analysis is on my roadmap.

**10. "How do you know your results are correct?"**
I cross-check two independent implementations: the bit-parallel simulator against a scalar truth-table simulator, bit for bit, on every net and every input pattern of four circuits. Monte Carlo results must match exhaustive simulation within a 10-sigma bound. SCOAP is checked against hand calculations, the PRNG against published reference outputs, and the adder against real arithmetic. I also test that clean circuits produce no flags. All of it runs under AddressSanitizer and UndefinedBehaviorSanitizer with zero warnings. Every benchmark number in the docs comes from a scripted, reproducible run.

**Bonus, how this connects to EDA work:** the netlist graph, levelization, topological traversals and forward/backward propagation are the same machinery as static timing analysis. Arrival times propagate forward and required times backward, just like controllability and observability here. Bit-parallel simulation is the same trick used in fault simulators.

---

## 12. Further reading

- M. Tehranipoor, F. Koushanfar, "A Survey of Hardware Trojan Taxonomy and Detection," *IEEE Design & Test of Computers*, 2010.
- R. S. Chakraborty, F. Wolff, S. Paul, C. Papachristou, S. Bhunia, "MERO: A Statistical Approach for Hardware Trojan Detection," *CHES* 2009.
- A. Waksman, M. Suozzo, S. Sethumadhavan, "FANCI: Identification of Stealthy Malicious Logic Using Boolean Functional Analysis," *ACM CCS* 2013.
- M. Hicks, M. Finnicum, S. T. King, M. M. K. Martin, J. M. Smith, "Overcoming an Untrusted Computing Base: Detecting and Removing Malicious Hardware Automatically," *IEEE S&P* 2010 (UCI).
- H. Salmani, "COTD: Reference-Free Hardware Trojan Detection and Recovery Based on Controllability and Observability in Gate-Level Netlist," *IEEE TIFS*, 2017.
- J. Zhang, F. Yuan, L. Wei, Y. Liu, Q. Xu, "DeTrust: Defeating Hardware Trust Verification with Stealthy Implicit-Triggered Hardware Trojans," *ACM CCS* 2014.
- L. H. Goldstein, "Controllability/Observability Analysis of Digital Circuits," *IEEE Transactions on Circuits and Systems*, 1979.
- D. Blackman, S. Vigna, "Scrambled Linear Pseudorandom Number Generators," *ACM Transactions on Mathematical Software*, 2021 (xoshiro256\*\*).
- Trust-Hub hardware trojan benchmarks: https://trust-hub.org
