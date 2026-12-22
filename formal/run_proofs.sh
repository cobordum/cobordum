#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
Z3_BIN="${Z3_BIN:-$(command -v z3 2>/dev/null || echo /opt/homebrew/bin/z3)}"
EVIDENCE_OUT="${COBORDUM_PROOF_OUTPUT:-${SCRIPT_DIR}/evidence.json}"

if [[ ! -x "${Z3_BIN}" ]]; then
  echo "ERROR: Z3 binary not found or not executable at: ${Z3_BIN}" >&2
  exit 2
fi

export SCRIPT_DIR Z3_BIN EVIDENCE_OUT

python3 -B - <<'PY'
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import time

script_dir = os.environ["SCRIPT_DIR"]
sys.path.insert(0, script_dir)
from proof_inventory import theorem_labels

z3_bin = os.environ["Z3_BIN"]
evidence_out = os.environ["EVIDENCE_OUT"]

proof_files = [
    "proof_01_state_machine.smt2",
    "proof_02_dual_sandbox.smt2",
    "proof_03_rbac_tenancy.smt2",
    "proof_04_permissions.smt2",
    "proof_05_audit_chain.smt2",
    "proof_06_compaction.smt2",
    "proof_07_guardrails_learning.smt2",
    "proof_08_swarm_multiagent.smt2",
    "proof_09_open_factory.smt2",
]

ver_proc = subprocess.run([z3_bin, "--version"], capture_output=True, text=True, timeout=10, check=True)
z3_version = ver_proc.stdout.strip()

print("=" * 84)
print(f"Cobordum Formal Verification Suite (SMT-LIB2)")
print(f"Solver : {z3_version} ({z3_bin})")
print(f"Dir    : {script_dir}")
print("=" * 84)

suite_start = time.perf_counter()
total_theorems = 0
total_unsat = 0
total_sat = 0
total_unknown = 0
total_errors = 0
all_passed = True

file_reports = []

theorem_re = re.compile(r"^THEOREM\s+([^:]+):\s*(.*)$")
seen_ids = set()
extras = sorted(f for f in os.listdir(script_dir) if f.endswith(".smt2") and f not in proof_files)
if extras:
    print(f"[FAIL] Unregistered proof files: {extras}", file=sys.stderr)
    all_passed = False
    total_errors += 1

for fname in proof_files:
    fpath = os.path.join(script_dir, fname)
    if not os.path.isfile(fpath):
        print(f"[FAIL] Missing proof file: {fpath}", file=sys.stderr)
        all_passed = False
        total_errors += 1
        continue

    with open(fpath, "rb") as f:
        raw_bytes = f.read()
    sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
    source_text = raw_bytes.decode("utf-8")

    unexpected_lines = []
    try:
        labels = theorem_labels(source_text, seen_ids)
    except ValueError as exc:
        unexpected_lines.append(str(exc))
        labels = []
    expected_checks = len(labels)

    # Solve the exact source whose bytes were fingerprinted, even if a file
    # changes on disk during the run.
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            [z3_bin, "-T:45", "-in"], input=source_text, capture_output=True, text=True, timeout=60
        )
    except subprocess.TimeoutExpired:
        proc = subprocess.CompletedProcess([z3_bin], 124, "", "Z3 timed out after 60s")
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    stdout_lines = [ln.replace("\r", "").strip() for ln in proc.stdout.splitlines() if ln.strip()]
    stderr_text = proc.stderr.strip()

    theorems = []
    current_id = None
    current_desc = None
    file_unsat = 0
    file_sat = 0
    file_unknown = 0
    file_errors = len(unexpected_lines)

    if proc.returncode != 0:
        file_errors += 1
    if stderr_text:
        file_errors += 1

    for line in stdout_lines:
        m = theorem_re.match(line)
        if m:
            if current_id is not None:
                file_errors += 1
                unexpected_lines.append(f"missing result for {current_id}")
            current_id = m.group(1).strip()
            current_desc = m.group(2).strip()
            continue

        if line in ("unsat", "sat", "unknown"):
            named = len(theorems) < len(labels) and labels[len(theorems)] == (current_id, current_desc)
            if not named:
                file_errors += 1
                unexpected_lines.append(f"missing or incorrect theorem label at query {len(theorems) + 1}")
            passed = named and line == "unsat"
            if line == "unsat":
                file_unsat += 1
            elif line == "sat":
                file_sat += 1
            else:
                file_unknown += 1
            theorems.append({
                "id": current_id or "(missing)",
                "description": current_desc or "(missing)",
                "result": line,
                "status": "PROVED" if passed else "FAILED",
            })
            current_id = None
            current_desc = None
        else:
            file_errors += 1
            unexpected_lines.append(line)

    if current_id is not None or len(theorems) != expected_checks or expected_checks == 0:
        file_errors += 1

    file_passed = (
        proc.returncode == 0
        and file_errors == 0
        and file_sat == 0
        and file_unknown == 0
        and file_unsat == expected_checks
        and expected_checks > 0
    )

    if not file_passed:
        all_passed = False

    total_theorems += len(theorems)
    total_unsat += file_unsat
    total_sat += file_sat
    total_unknown += file_unknown
    total_errors += file_errors

    status_tag = "PASS" if file_passed else "FAIL"
    print(f"\n[{status_tag}] {fname} ({file_unsat}/{expected_checks} unsat, {elapsed_ms:.2f} ms)")
    for th in theorems:
        mark = "OK  " if th["status"] == "PROVED" else "FAIL"
        print(f"  [{mark}] {th['id']:<42} -> {th['result']:<7} | {th['description']}")
    if stderr_text:
        print(f"  [STDERR] {stderr_text}", file=sys.stderr)
    if unexpected_lines:
        print(f"  [UNEXPECTED] {unexpected_lines}", file=sys.stderr)

    file_reports.append({
        "file": fname,
        "sha256": sha256_hex,
        "exit_code": proc.returncode,
        "duration_ms": elapsed_ms,
        "expected_check_sats": expected_checks,
        "unsat_count": file_unsat,
        "sat_count": file_sat,
        "unknown_count": file_unknown,
        "error_count": file_errors,
        "stderr": stderr_text,
        "unexpected_output": unexpected_lines,
        "status": "PASS" if file_passed else "FAIL",
        "theorems": theorems,
    })

suite_elapsed_ms = round((time.perf_counter() - suite_start) * 1000.0, 2)

evidence = {
    "schema_version": "1.0.0",
    "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "solver": {
        "binary": z3_bin,
        "version": z3_version,
    },
    "summary": {
        "status": "PASS" if all_passed else "FAIL",
        "proof_files": len(file_reports),
        "total_theorems": total_theorems,
        "unsat_count": total_unsat,
        "sat_count": total_sat,
        "unknown_count": total_unknown,
        "error_count": total_errors,
        "duration_ms": suite_elapsed_ms,
    },
    "proofs": file_reports,
}

with open(evidence_out, "w", encoding="utf-8") as f:
    json.dump(evidence, f, indent=2)
    f.write("\n")

print("\n" + "=" * 84)
print(
    f"SUMMARY: {'ALL PROOFS VERIFIED (PASS)' if all_passed else 'VERIFICATION FAILED'} | "
    f"Files: {len(file_reports)} | Theorems: {total_theorems} | "
    f"unsat: {total_unsat} | sat: {total_sat} | unknown: {total_unknown} | "
    f"errors: {total_errors} | Time: {suite_elapsed_ms:.2f} ms"
)
print(f"Evidence report written to: {evidence_out}")
print("=" * 84)

sys.exit(0 if all_passed else 1)
PY
