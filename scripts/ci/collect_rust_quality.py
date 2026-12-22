#!/usr/bin/env python3
"""Collect Rust quality evidence: rustfmt, clippy, hexagonal purity, unsafe_code=forbid, and tests."""

from __future__ import annotations

import argparse
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parent))
from evidence_lib import (  # noqa: E402
    EXPECTED_WORKSPACE_CRATES,
    build_suite_envelope,
    check_unsafe_code_forbid,
    detect_git_metadata,
    parse_cargo_test_output,
    repo_root,
    run_cmd,
    write_json,
)

FORBIDDEN_DOMAIN_DEPS = ("tokio", "sqlx", "axum", "reqwest", "tower")


def main() -> int:
    parser = argparse.ArgumentParser(description="Collect Rust quality & test evidence")
    parser.add_argument("--output", required=True, help="Path to output rust-quality.json")
    parser.add_argument("--git-sha", default=None)
    parser.add_argument("--git-ref", default=None)
    parser.add_argument("--workflow-run-id", default=os.environ.get("GITHUB_RUN_ID", "local"))
    args = parser.parse_args()

    root = repo_root()
    git_sha, git_ref = detect_git_metadata(root, args.git_sha, args.git_ref)
    suite_t0 = time.perf_counter()

    checks: List[Dict[str, Any]] = []
    errors: List[str] = []

    _, rustc_ver, _, _ = run_cmd(["rustc", "--version"], cwd=root)
    _, cargo_ver, _, _ = run_cmd(["cargo", "--version"], cwd=root)

    # 1. rustfmt check
    rc, out, err, dur = run_cmd(["cargo", "fmt", "--all", "--", "--check"], cwd=root)
    checks.append(
        {
            "id": "rustfmt",
            "status": "PASS" if rc == 0 else "FAIL",
            "duration_ms": dur,
            "details": {"exit_code": rc},
        }
    )
    if rc != 0:
        errors.append(f"cargo fmt --check failed (exit {rc}): {(out + err).strip()[:500]}")

    # 2. clippy -D warnings
    rc, out, err, dur = run_cmd(
        ["cargo", "clippy", "--workspace", "--all-targets", "--locked", "--", "-D", "warnings"],
        cwd=root,
    )
    checks.append(
        {
            "id": "clippy",
            "status": "PASS" if rc == 0 else "FAIL",
            "duration_ms": dur,
            "details": {"exit_code": rc},
        }
    )
    if rc != 0:
        errors.append(f"cargo clippy failed (exit {rc}): {(err or out).strip()[-600:]}")

    # 3. Hexagonal domain purity check (cobordum-domain must have zero async/HTTP/SQL deps)
    rc, out, err, dur = run_cmd(
        ["cargo", "tree", "--color=never", "-p", "cobordum-domain", "--locked", "--edges", "normal"], cwd=root
    )
    forbidden_found = [
        dep for dep in FORBIDDEN_DOMAIN_DEPS if any(f" {dep} v" in ln or ln.startswith(f"{dep} v") for ln in out.splitlines())
    ]
    purity_ok = rc == 0 and not forbidden_found
    checks.append(
        {
            "id": "hexagonal_domain_purity",
            "status": "PASS" if purity_ok else "FAIL",
            "duration_ms": dur,
            "details": {"forbidden_deps_found": forbidden_found, "exit_code": rc},
        }
    )
    if not purity_ok:
        errors.append(
            f"Hexagonal purity failed (rc={rc}, forbidden_deps_found={forbidden_found})"
        )

    # 4. unsafe_code = "forbid" static check
    t0 = time.perf_counter()
    unsafe_ok, unsafe_metrics, unsafe_errs = check_unsafe_code_forbid(root)
    dur = round((time.perf_counter() - t0) * 1000.0, 2)
    checks.append(
        {
            "id": "unsafe_code_forbid",
            "status": "PASS" if unsafe_ok else "FAIL",
            "duration_ms": dur,
            "details": unsafe_metrics,
        }
    )
    errors.extend(unsafe_errs)

    # 5. Compile all tests (including e2e_ollama_ so live tests never bit-rot)
    rc, out, err, dur = run_cmd(["cargo", "test", "--workspace", "--locked", "--no-run"], cwd=root)
    checks.append(
        {
            "id": "cargo_test_compile_all",
            "status": "PASS" if rc == 0 else "FAIL",
            "duration_ms": dur,
            "details": {"exit_code": rc},
        }
    )
    if rc != 0:
        errors.append(f"cargo test --no-run failed (exit {rc}): {(err or out).strip()[-600:]}")

    # 6. Execute tests per workspace crate for exact attribution
    by_crate: Dict[str, Any] = {}
    total_targets = 0
    total_passed = 0
    total_failed = 0
    total_ignored = 0
    total_filtered_out = 0
    tests_ok = True
    test_t0 = time.perf_counter()

    for crate in EXPECTED_WORKSPACE_CRATES:
        rc, out, _, dur = run_cmd(
            [
                "cargo",
                "test",
                "--color=never",
                "--locked",
                "--no-fail-fast",
                "--package",
                crate,
                "--",
                "--color=never",
                "--skip",
                "e2e_ollama_",
            ],
            cwd=root,
            # Cargo writes target headers to stderr and test summaries to stdout.
            combine_output=True,
        )
        parsed = parse_cargo_test_output(out)
        if not parsed["targets"] or any(t["name"] == "default" for t in parsed["targets"]):
            tests_ok = False
            errors.append(f"Could not attribute cargo test results to targets for {crate}")
        by_crate[crate] = {
            "exit_code": rc,
            "passed": parsed["passed"],
            "failed": parsed["failed"],
            "ignored": parsed["ignored"],
            "filtered_out": parsed["filtered_out"],
            "duration_ms": dur,
            "targets": parsed["targets"],
        }
        total_targets += len(parsed["targets"])
        total_passed += parsed["passed"]
        total_failed += parsed["failed"]
        total_ignored += parsed["ignored"]
        total_filtered_out += parsed["filtered_out"]
        if rc != 0 or parsed["failed"] > 0:
            tests_ok = False
            errors.append(
                f"cargo test --package {crate} failed (rc={rc}, failed={parsed['failed']})"
            )

    test_dur_ms = round((time.perf_counter() - test_t0) * 1000.0, 2)
    if total_passed <= 0:
        tests_ok = False
        errors.append("cargo test reported 0 passed tests")

    checks.append(
        {
            "id": "cargo_test_workspace",
            "status": "PASS" if tests_ok else "FAIL",
            "duration_ms": test_dur_ms,
            "details": {
                "total_targets": total_targets,
                "total_passed": total_passed,
                "total_failed": total_failed,
                "total_ignored": total_ignored,
                "total_filtered_out": total_filtered_out,
            },
        }
    )

    metrics = {
        "rustc_version": rustc_ver.strip(),
        "cargo_version": cargo_ver.strip(),
        "workspace_crates": EXPECTED_WORKSPACE_CRATES,
        "unsafe_code_forbid_crates": unsafe_metrics["unsafe_code_forbid_crates"],
        "unsafe_occurrences_found": unsafe_metrics["unsafe_occurrences_found"],
        "tests": {
            "total_targets": total_targets,
            "total_passed": total_passed,
            "total_failed": total_failed,
            "total_ignored": total_ignored,
            "total_filtered_out": total_filtered_out,
            "by_crate": by_crate,
        },
    }

    envelope = build_suite_envelope(
        suite="rust-quality",
        git_sha=git_sha,
        git_ref=git_ref,
        workflow_run_id=args.workflow_run_id,
        duration_ms=(time.perf_counter() - suite_t0) * 1000.0,
        checks=checks,
        metrics=metrics,
        artifacts=[],
        errors=errors,
    )
    write_json(Path(args.output), envelope)
    print(
        f"[rust-quality] status={envelope['status']} passed={total_passed} "
        f"failed={total_failed} unsafe={unsafe_metrics['unsafe_occurrences_found']}"
    )
    return 0 if envelope["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
