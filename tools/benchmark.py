#!/usr/bin/env python3
"""benchmark.py - measure TrojanScope on generated circuits of ~1k, ~10k and ~100k gates.

Every number written to the output file comes from this run: the script
generates the circuits (tools/gen_circuit.py, fixed seed, with an injected
10-input trigger), runs the real binary several times, reads the timings the
tool measured itself from its JSON report, and also measures process wall time.

Usage (normally via `make benchmark`):
    python3 tools/benchmark.py --binary build/trojanscope --out examples/benchmark.txt

Part of TrojanScope (Gana Waleed). Python 3 standard library only.
"""
import argparse
import datetime
import json
import os
import platform
import statistics
import subprocess
import sys
import time

SIZES = [1000, 10000, 100000]
SEED = 2026
TROJAN_WIDTH = 10
VECTORS = 1000000
RUNS = 3

TOOLS_DIR = os.path.dirname(os.path.abspath(__file__))


def read_first_line(path, prefix):
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                if line.startswith(prefix):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return "unknown"


def machine_description():
    cpu = read_first_line("/proc/cpuinfo", "model name")
    mem = read_first_line("/proc/meminfo", "MemTotal")
    try:
        mem = f"{int(mem.split()[0]) / 1024 / 1024:.1f} GiB"
    except (ValueError, IndexError):
        pass
    try:
        compiler = subprocess.run(["g++", "--version"], capture_output=True, text=True).stdout.splitlines()[0]
    except (OSError, IndexError):
        compiler = "unknown"
    return [
        "Machine:  cloud VM (virtualised, shared hardware - expect some run-to-run noise)",
        f"CPU:      {cpu}, {os.cpu_count()} vCPUs visible (TrojanScope uses one thread)",
        f"Memory:   {mem}",
        f"OS:       {platform.system()} {platform.release()}",
        f"Compiler: {compiler}, flags -std=c++17 -O2 (no -march=native)",
    ]


def trojan_info(bench_path):
    """Reads the trigger/payload names the generator wrote into the header."""
    with open(bench_path, encoding="utf-8") as f:
        for line in f:
            if line.startswith("# trojan:"):
                fields = dict(item.split("=", 1) for item in line[len("# trojan:"):].split())
                return fields["trigger"], fields["payload"]
    return None, None


def run_once(binary, bench_path, json_path):
    start = time.perf_counter()
    subprocess.run([binary, "--vectors", str(VECTORS), "--top", "5", "--json", json_path, bench_path],
                   check=True, stdout=subprocess.DEVNULL)
    wall = time.perf_counter() - start
    with open(json_path, encoding="utf-8") as f:
        report = json.load(f)
    return wall, report


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--binary", default="build/trojanscope")
    parser.add_argument("--out", default="examples/benchmark.txt")
    parser.add_argument("--work", default="build/bench", help="directory for generated circuits")
    parser.add_argument("--runs", type=int, default=RUNS)
    args = parser.parse_args()
    os.makedirs(args.work, exist_ok=True)

    rows = []
    detection_notes = []
    for size in SIZES:
        bench = os.path.join(args.work, f"rand_{size}.bench")
        report_path = os.path.join(args.work, f"rand_{size}.json")
        subprocess.run([sys.executable, os.path.join(TOOLS_DIR, "gen_circuit.py"), "--gates", str(size),
                        "--seed", str(SEED), "--trojan", str(TROJAN_WIDTH), "-o", bench], check=True,
                       stderr=subprocess.DEVNULL)
        trigger, payload = trojan_info(bench)
        runs = []
        for _ in range(args.runs):
            wall, report = run_once(args.binary, bench, report_path)
            runs.append((report["timing_seconds"]["simulate"], wall, report))
            print(f"  {size:>7} gates: simulate {runs[-1][0]:.3f} s, wall {wall:.3f} s", file=sys.stderr)
        runs.sort(key=lambda r: r[0])
        sim, _, report = runs[len(runs) // 2]           # the run with the median simulation time
        wall = statistics.median(r[1] for r in runs)
        circuit = report["circuit"]
        timing = report["timing_seconds"]
        rows.append({
            "gates": circuit["gates"], "inputs": circuit["inputs"], "outputs": circuit["outputs"],
            "depth": circuit["depth"], "parse": timing["parse"], "sim": sim,
            "rest": timing["probability"] + timing["scoap"] + timing["detect"],
            "vps": report["summary"]["vectors_per_second"],
            "geps": report["summary"]["gate_evaluations_per_second"],
            "wall": wall, "flagged": report["summary"]["flagged_nets"],
            "groups": report["summary"]["trigger_groups"],
        })
        net = next((n for n in report["nets"] if n["name"] == trigger), None)
        group_index = next((i + 1 for i, g in enumerate(report["trigger_groups"]) if trigger in g["members"]), None)
        group = report["trigger_groups"][group_index - 1] if group_index else None
        detection_notes.append(
            f"  {circuit['gates']:>7,} gates: injected trigger {trigger} measured P(1) = {net['p1_simulated']:.6f} "
            f"(exact 1/1024 = 0.000977), flagged = {'yes' if net['flagged'] else 'NO'}, rank {net['rank']} of "
            f"{circuit['gates']:,}; trigger group {group_index} of {report['summary']['trigger_groups']}, "
            f"payload reported = {group.get('payload') if group else None} (injected: {payload})")

    lines = [
        f"TrojanScope benchmark - generated by `make benchmark` on {datetime.date.today().isoformat()}",
        "Every number below was measured by this run; nothing is estimated or copied.",
        "",
        *machine_description(),
        "",
        f"Method: random combinational circuits from tools/gen_circuit.py (seed {SEED}), each with an",
        f"injected {TROJAN_WIDTH}-input AND-tree trigger (activation probability 2^-{TROJAN_WIDTH}) XORed into one output.",
        f"Each circuit analysed {args.runs} times with {VECTORS:,} random vectors; the run with the median",
        "simulation time is shown, wall time is the median of all runs.",
        "  parse  = reading and levelizing the .bench file (measured inside the tool)",
        "  sim    = bit-parallel simulation incl. flattening the netlist (measured inside the tool)",
        "  other  = analytical probability + SCOAP + scoring/grouping (measured inside the tool)",
        "  wall   = whole process as seen from outside, incl. writing a full JSON report",
        "  gate-evals/s = vectors/s x gates (one gate evaluated for one vector)",
        "",
        f"{'gates':>8} {'inputs':>7} {'outputs':>8} {'depth':>6} {'parse':>9} {'sim':>9} {'other':>9} "
        f"{'vectors/s':>11} {'gate-evals/s':>13} {'wall':>9} {'flagged':>8}",
    ]
    for r in rows:
        lines.append(
            f"{r['gates']:>8,} {r['inputs']:>7,} {r['outputs']:>8,} {r['depth']:>6} {r['parse']:>8.3f}s "
            f"{r['sim']:>8.3f}s {r['rest']:>8.3f}s {r['vps'] / 1e6:>9.2f} M {r['geps'] / 1e9:>11.2f} G "
            f"{r['wall']:>8.3f}s {r['flagged']:>8}")
    lines += ["", "Detection of the injected trigger:", *detection_notes, "",
              "Flagged nets other than the trigger tree are naturally rare or constant nets in the random",
              "logic (false positives from the trojan's point of view), reported as they came out.",
              ""]
    text = "\n".join(lines)
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(text)
    print(text)


if __name__ == "__main__":
    main()
