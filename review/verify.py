#!/usr/bin/env python3
"""Replay review models, satisfiability controls and compiled-domain comparisons.

Run make review from the repository root. No Python dependencies. Fail on
unknown, solver errors, missing checks, unexpected witnesses or table drift.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "formal"))
from proof_inventory import commands, unique_keys  # noqa: E402

Z3 = os.environ.get("Z3_BIN", "z3")
# (proof number, group): emitted rows. Keep independent of the Rust loops.
TABLES = {
    ("01", "tool_states"): 6 * 6,
    ("01", "selection"): 8 * (1 + 10 * 3 * 7 * 5),
    ("01", "exclusive_heads"): 5,
    ("03", "actions"): 14 * 14,
    ("03", "org_roles"): 3 * 14,
    ("03", "project_roles"): 4 * 14,
    ("03", "authorization"): 3 * 4 * 5 * 14,
    ("04", "initial_permission"): 3 * 2,
    ("04", "runtime_permission"): 3 * 2 * 2 * 2,
    ("04", "permission_form"): 1 + 8 * 2 * 2,
    ("06", "compaction_boundary"): 8 * 5 * 2 * 4,
    ("06", "compaction_scan"): 6 * 3 * 2 * 4 * 8 * 3,
    ("07", "learning_delta"): 256,
    ("07", "promotion"): 3 * 4 * 7 * 7 * 2,
    ("08", "sandbox"): 9,
    ("08", "taint"): 9,
    ("08", "spawn"): 7 * 7 * 4 * 4,
    ("08", "relations"): 2**7 * 9 * 4,
    ("08", "dag"): 2**9,
    ("08", "descendants"): 4**3 * 3,
    ("09", "gate"): 2 * 2 * 4,
    ("09", "transitions"): 9 * 132,
    ("10", "checkpoints"): 7 * 6 * 5 * 8,
    ("10", "gate_predicates"): 9 * 3,
    ("10", "reminders"): 2 * 2 * 5 * 7,
    ("10", "cron_firing"): 2 * 7 * 7,
    ("10", "worker_range"): 16 * 16,
    ("10", "case_score"): 127,
    ("10", "suite_score"): 127 * 2 * 7,
    ("10", "token_budget"): 9 * 4 * 5 * 4 * 7,
    ("10", "budget_scope"): 4 * 4 * 4 * 4 * 2,
    ("10", "budget_turn"): 4 * 4 * 4 * (1 + 2 + 2 + 1) * 2,
    ("10", "admission"): 2 * 2 * 2 * 4 * 4,
    ("10", "window"): 5 * 4 * 15,
    ("11", "worker_opening"): 4 * 4 * 2**8,
    ("12", "history_opening"): 6**3 * 5,
    ("12", "history_cost"): 4 * 3**4,
    ("12", "mcp_discovery"): 3**3 * 2**2,
    ("13", "swarm_outcome"): 4 * 2 * 7,
    ("13", "swarm_fold"): 3 * 3,
    ("14", "sequence"): 9,
    ("14", "event_page"): 2 * 4 * 3 * (1 + 6 + 6**2 + 6**3),
    ("15", "gate_outputs"): 4 * 2 * 6,
    ("16", "webhook_scopes"): 3 * 4 * 4 * 3 * 2 * 2,
    ("16", "webhook_events"): 2**5 * 5 * 2,
    ("17", "resume_entry"): 10 * 2 * 7 * 5,
    ("18", "transition_outcome"): 9 * 132,
}
PROOF = re.compile(
    r'^\(echo "(THEOREM [^"\n]+)"\)\n\(push\)\n(.*?)^\(check-sat\)\n\(pop\)',
    re.MULTILINE | re.DOTALL,
)
# Only these branches intentionally project multiple inputs onto one
# equality. Empty and whitespace answers have the same gate semantics.
# Assertion bit vectors of length n have n+1 possible population counts.
DISTINCT = {
    ("09", "gate"): 2 * 2 * 3,
    ("10", "case_score"): sum(range(1, 8)),
    ("10", "suite_score"): sum(range(1, 8)) * 2 * 7,
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def with_controls(name, source, queries):
    """Require SAT immediately before each negative query's last assertion.

    Check the original assertion as well. This catches inconsistent earlier
    premises but cannot establish reachability inside one compound assertion.
    """
    pieces, expected = [], []
    offset = count = 0
    label_at = claim_at = None
    for pos, command in commands(source):
        if re.match(r"\(\s*(push|pop)\b", command):
            claim_at = None
        elif re.match(r"\(\s*assert\b", command):
            claim_at = pos
        elif command.startswith("(echo "):
            require(count < len(queries) and label_at is None, f"{name}: unexpected {command}")
            label, _ = queries[count]
            require(command == f'(echo "{label}")', f"{name}: expected label {label!r}, got {command}")
            label_at = pos
        elif command == "(check-sat)":
            require(label_at is not None, f"{name}: missing query label")
            label, answer = queries[count]
            output = [label, answer]
            if answer == "unsat":
                require(claim_at is not None, f"{name}: missing assertion for {label}")
                # Both label-before-assert and assert-before-label occur.
                control = f"CONTROL {label}"
                pieces.extend((source[offset:claim_at], f'(echo "{control}")\n(check-sat)\n'))
                offset = claim_at
                index = 0 if claim_at < label_at else 1
                output[index:index] = [control, "sat"]
            expected.extend(output)
            count += 1
            label_at = claim_at = None
    require(count and count == len(queries), f"{name}: query count changed to {count}")
    pieces.append(source[offset:])
    return "".join(pieces), expected


class Counterexample(ValueError):
    """A query expected to be unsatisfiable has a model."""


def solve(name, source, expected):
    proc = subprocess.run(
        [Z3, "-T:45", "-in"], input=source, cwd=ROOT, timeout=60,
        capture_output=True, text=True, check=False,
    )
    require(
        not proc.returncode and not proc.stderr.strip(),
        f"{name}: solver failed ({proc.returncode}) {proc.stderr[:500]} {proc.stdout[-500:]}",
    )
    actual = proc.stdout.splitlines()
    for i, (found, wanted) in enumerate(zip(actual, expected)):
        if found != wanted:
            error = Counterexample if wanted == "unsat" and found == "sat" else ValueError
            label = next((f" ({s})" for s in reversed(expected[:i]) if s not in ("sat", "unsat")), "")
            raise error(f"{name}, output {i+1}{label}: expected {wanted!r}, got {found!r}")
    require(len(actual) == len(expected), f"{name}: {len(actual)} outputs, expected {len(expected)}")


def replay():
    models = HERE / "formal"
    inventory = (HERE / "expected.json").read_bytes()
    manifest = json.loads(inventory, object_pairs_hook=unique_keys)
    require(set(manifest) == {p.name for p in models.glob("*.smt2")}, "review model inventory changed")
    records = {}
    seen = set()
    for name, results in manifest.items():
        source = (models / name).read_bytes()
        queries = []
        require(isinstance(results, dict) and results, f"{name}: missing expectations")
        for label, result in results.items():
            require(label not in seen and result in ("sat", "unsat"), f"invalid expectation {label}")
            seen.add(label)
            queries.append((f"{label} {result}", result))
        guarded, expected = with_controls(name, source.decode("utf-8"), queries)
        solve(name, guarded, expected)
        prefixes = sum(line.startswith("CONTROL ") for line in expected)
        require(prefixes == expected.count("unsat"), f"{name}: missing satisfiable prefix")
        records[name] = {
            "sha256": hashlib.sha256(source).hexdigest(),
            "unsat": expected.count("unsat"),
            "sat": expected.count("sat") - prefixes,
            "sat_prefixes": prefixes,
        }
    return {"expected_sha256": hashlib.sha256(inventory).hexdigest(), "models": records}


def assumptions():
    """Check both the premises and the original theorems before reusing definitions."""
    definitions = {}
    controls = 0
    for path in sorted((ROOT / "formal").glob("proof_*.smt2")):
        number = path.name.split("_")[1]
        if number == "05":
            # The abstract injectivity axioms use infinite sorts. Testing finite
            # model finding there would not establish a useful guard condition.
            continue
        source = path.read_text()
        stripped, count = PROOF.subn("", source)
        require(count and all(cmd != "(check-sat)" for _, cmd in commands(stripped)),
                f"{path.name}: unexpected theorem layout")
        require(number not in definitions, f"duplicate proof number {number}")
        definitions[number] = stripped
        queries = [(m[1], "unsat") for m in PROOF.finditer(source)]
        solve(path.name, *with_controls(path.name, source, queries))
        controls += count
    require(controls == 62, f"non-vacuity control count changed to {controls}")
    marker = "; End of reusable function definitions."
    for number, name in [
        ("10", "contracts"),
        ("11", "worker_receipts"),
        ("12", "model_history"),
        ("13", "workflows"),
        ("14", "timeline"),
        ("15", "gate_outputs"),
        ("16", "event_outbox"),
        ("17", "resume_entry"),
        ("18", "benchmark"),
    ]:
        contract = (HERE / "formal" / f"{name}.smt2").read_text()
        require(number not in definitions, f"duplicate proof number {number}")
        require(contract.count(marker) == 1, f"missing or duplicate {name} definition marker")
        definitions[number] = contract.split(marker)[0]
    return definitions, controls


def check_rows(name, definitions, rows):
    def check(batch):
        # A SAT mismatch refutes at least one observed Rust equality. Demand
        # SAT beforehand to rule out inconsistent definitions.
        question = "(or " + "\n".join(f"(not {expr})" for expr in batch) + ")"
        query = definitions + f"\n(check-sat)\n(assert {question})\n(check-sat)\n"
        solve(f"Rust/{name}", query, ["sat", "unsat"])

    try:
        check(rows)
    except Counterexample as error:
        # Locate a concrete failing observation only on a mismatch. A group
        # may contain thousands of cases and needs one solver run on success.
        lo, hi = 0, len(rows)
        while hi - lo > 1:
            mid = (lo + hi) // 2
            try:
                check(rows[lo:mid])
            except Counterexample:
                hi = mid
            else:
                lo = mid
        raise ValueError(f"Rust/{name} disagrees at row {lo+1}: {rows[lo]}") from error


def compare(definitions):
    proc = subprocess.run(
        ["cargo", "run", "--quiet", "--locked", "-p", "cobordum-domain", "--example", "proof_cases"],
        cwd=ROOT, stdout=subprocess.PIPE, text=True, check=True,
    )
    groups = collections.defaultdict(list)
    for line in proc.stdout.splitlines():
        marker, number, name, formula = line.split("\t")
        require(marker == "COMPARE" and formula.startswith("("), f"unexpected probe output {line!r}")
        groups[number, name].append(formula)
    counts = {key: len(rows) for key, rows in groups.items()}
    require(counts == TABLES, f"Rust comparison inventory changed: {counts}")
    for (number, name), rows in groups.items():
        distinct = DISTINCT.get((number, name), len(rows))
        require(len(set(rows)) == distinct, f"Rust/{name}: expected {distinct} distinct observations")
        check_rows(name, definitions[number], rows)
    return {f"{number}.{name}": count for (number, name), count in counts.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Emit the verified inventory for CI")
    args = parser.parse_args()
    result = replay()
    definitions, result["core_controls"] = assumptions()
    counts = result["rust_comparisons"] = compare(definitions)
    if args.json:
        print(json.dumps(result, sort_keys=True))
    else:
        unsat = sum(m["unsat"] for m in result["models"].values())
        sat = sum(m["sat"] for m in result["models"].values())
        print(f"Review models: {unsat} UNSAT with SAT prefixes, {sat} expected SAT witnesses and controls.")
        print(f"Existing theorem controls: {result['core_controls']} SAT before the final assertion.")
        print(f"Compiled Rust comparisons: {sum(counts.values()):,} rows in {len(counts)} groups, all agree.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"Review verification failed: {error}", file=sys.stderr)
        sys.exit(1)
