#!/usr/bin/env python3
"""Collect Z3 formal verification evidence and independently verify every .smt2 SHA-256."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parent))
from evidence_lib import (  # noqa: E402
    build_suite_envelope,
    detect_git_metadata,
    is_safe_relative_path,
    make_artifact_record,
    repo_root,
    run_cmd,
    sha256_file,
    write_json,
)

MIN_PROOF_FILES = 9
MIN_THEOREMS = 67


def main() -> int:
    parser = argparse.ArgumentParser(description="Collect Z3 formal proof evidence")
    parser.add_argument("--output", required=True, help="Path to output formal-proofs.json")
    parser.add_argument("--use-existing", action="store_true", help="Read existing formal/evidence.json without re-running Z3")
    parser.add_argument("--git-sha", default=None)
    parser.add_argument("--git-ref", default=None)
    parser.add_argument("--workflow-run-id", default=os.environ.get("GITHUB_RUN_ID", "local"))
    args = parser.parse_args()

    root = repo_root()
    git_sha, git_ref = detect_git_metadata(root, args.git_sha, args.git_ref)
    suite_t0 = time.perf_counter()

    checks: List[Dict[str, Any]] = []
    errors: List[str] = []
    artifacts: List[Dict[str, Any]] = []

    formal_dir = root / "formal"
    evidence_path = formal_dir / "evidence.json"

    if not args.use_existing:
        rc, out, err, dur = run_cmd(["bash", str(formal_dir / "run_proofs.sh")], cwd=root)
        checks.append(
            {
                "id": "z3_run_proofs",
                "status": "PASS" if rc == 0 else "FAIL",
                "duration_ms": dur,
                "details": {"exit_code": rc},
            }
        )
        if rc != 0:
            errors.append(f"formal/run_proofs.sh failed (exit {rc}): {(err or out).strip()[-500:]}")

    metrics: Dict[str, Any] = {
        "solver": {},
        "proof_files": 0,
        "total_theorems": 0,
        "unsat_count": 0,
        "sat_count": 0,
        "unknown_count": 0,
        "error_count": 0,
        "formal_evidence_sha256": "",
        "proof_digests": {},
    }

    t0 = time.perf_counter()
    digest_ok = True
    if not evidence_path.is_file():
        digest_ok = False
        errors.append(f"Missing formal evidence file: {evidence_path}")
    else:
        try:
            raw = json.loads(evidence_path.read_text(encoding="utf-8"))
        except Exception as exc:
            digest_ok = False
            errors.append(f"Failed parsing formal/evidence.json: {exc}")
            raw = {}

        if isinstance(raw, dict) and raw:
            summary = raw.get("summary", {}) or {}
            proofs = raw.get("proofs", []) or []
            artifacts.append(make_artifact_record(root, evidence_path))

            disk_smt2 = sorted(p.name for p in formal_dir.glob("*.smt2"))
            reported_files: set[str] = set()
            proof_digests: Dict[str, Any] = {}

            for entry in proofs:
                if not isinstance(entry, dict):
                    digest_ok = False
                    errors.append("Non-object entry in formal/evidence.json proofs")
                    continue
                fname = str(entry.get("file", ""))
                if fname in reported_files:
                    digest_ok = False
                    errors.append(f"Duplicate proof file in formal/evidence.json: {fname}")
                    continue
                reported_files.add(fname)

                fpath = is_safe_relative_path(formal_dir, fname)
                if fpath is None or not fpath.is_file():
                    digest_ok = False
                    errors.append(f"Unsafe or missing proof file: {fname!r}")
                    continue

                disk_sha = sha256_file(fpath)
                if disk_sha != entry.get("sha256"):
                    digest_ok = False
                    errors.append(f"SHA-256 mismatch for {fname}: disk={disk_sha} report={entry.get('sha256')}")
                expected_cs = int(entry.get("expected_check_sats", 0))
                unsat_cs = int(entry.get("unsat_count", 0))
                sat_cs = int(entry.get("sat_count", 0))
                unk_cs = int(entry.get("unknown_count", 0))
                err_cs = int(entry.get("error_count", 0))
                theorems_list = entry.get("theorems", []) or []
                disk_check_sats = sum(
                    1
                    for ln in fpath.read_text(encoding="utf-8").splitlines()
                    if ln.split(";", 1)[0].strip() == "(check-sat)"
                )
                theorems_all_proved = (
                    isinstance(theorems_list, list)
                    and len(theorems_list) == unsat_cs
                    and all(
                        isinstance(th, dict)
                        and th.get("result") == "unsat"
                        and th.get("status") == "PROVED"
                        for th in theorems_list
                    )
                )
                if (
                    entry.get("status") != "PASS"
                    or expected_cs <= 0
                    or expected_cs != disk_check_sats
                    or unsat_cs != expected_cs
                    or sat_cs != 0
                    or unk_cs != 0
                    or err_cs != 0
                    or not theorems_all_proved
                ):
                    digest_ok = False
                    errors.append(
                        f"Proof file {fname} failed invariant: status={entry.get('status')}, "
                        f"unsat={unsat_cs}/{expected_cs} (disk={disk_check_sats}), sat={sat_cs}, "
                        f"unknown={unk_cs}, err={err_cs}, theorems_proved={theorems_all_proved}"
                    )
                artifacts.append(make_artifact_record(root, fpath))
                proof_digests[fname] = {
                    "sha256": disk_sha,
                    "expected_check_sats": expected_cs,
                    "unsat_count": unsat_cs,
                    "status": entry.get("status", "FAIL"),
                }

            missing_on_report = sorted(set(disk_smt2) - reported_files)
            if missing_on_report:
                digest_ok = False
                errors.append(f"Unverified .smt2 files on disk: {missing_on_report}")

            proof_files = int(summary.get("proof_files", 0))
            total_theorems = int(summary.get("total_theorems", 0))
            unsat_count = int(summary.get("unsat_count", 0))
            sat_count = int(summary.get("sat_count", 0))
            unknown_count = int(summary.get("unknown_count", 0))
            error_count = int(summary.get("error_count", 0))
            digest_unsat_sum = sum(int(v.get("unsat_count", 0)) for v in proof_digests.values())

            if summary.get("status") != "PASS":
                digest_ok = False
                errors.append(f"formal/evidence.json summary.status={summary.get('status')}")
            if proof_files < MIN_PROOF_FILES or proof_files != len(proof_digests):
                digest_ok = False
                errors.append(f"proof_files={proof_files} (digests={len(proof_digests)}) < required {MIN_PROOF_FILES}")
            if total_theorems < MIN_THEOREMS:
                digest_ok = False
                errors.append(f"total_theorems={total_theorems} < required {MIN_THEOREMS}")
            if (
                unsat_count != total_theorems
                or digest_unsat_sum != total_theorems
                or sat_count != 0
                or unknown_count != 0
                or error_count != 0
            ):
                digest_ok = False
                errors.append(
                    f"Theorem invariant failed: unsat={unsat_count}/{total_theorems} "
                    f"(digest_sum={digest_unsat_sum}), sat={sat_count}, unknown={unknown_count}, errors={error_count}"
                )

            metrics = {
                "solver": raw.get("solver", {}),
                "proof_files": proof_files,
                "total_theorems": total_theorems,
                "unsat_count": unsat_count,
                "sat_count": sat_count,
                "unknown_count": unknown_count,
                "error_count": error_count,
                "formal_evidence_sha256": sha256_file(evidence_path),
                "proof_digests": proof_digests,
            }

    checks.append(
        {
            "id": "formal_evidence_integrity",
            "status": "PASS" if digest_ok else "FAIL",
            "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "details": {
                "proof_files": metrics["proof_files"],
                "unsat_count": metrics["unsat_count"],
                "total_theorems": metrics["total_theorems"],
            },
        }
    )

    envelope = build_suite_envelope(
        suite="formal-proofs",
        git_sha=git_sha,
        git_ref=git_ref,
        workflow_run_id=args.workflow_run_id,
        duration_ms=(time.perf_counter() - suite_t0) * 1000.0,
        checks=checks,
        metrics=metrics,
        artifacts=artifacts,
        errors=errors,
    )
    write_json(Path(args.output), envelope)
    print(
        f"[formal-proofs] status={envelope['status']} "
        f"unsat={metrics['unsat_count']}/{metrics['total_theorems']} files={metrics['proof_files']}"
    )
    return 0 if envelope["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
