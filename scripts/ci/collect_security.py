#!/usr/bin/env python3
"""Collect supply-chain security evidence: cargo-audit, cargo-deny, uncompiled-rsa proof, and CycloneDX 1.5 SBOM."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import time
import tomllib
from pathlib import Path
from typing import Any, Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parent))
from evidence_lib import (  # noqa: E402
    build_suite_envelope,
    detect_git_metadata,
    generate_cyclonedx_from_cargo_lock,
    make_artifact_record,
    repo_root,
    run_cmd,
    write_json,
)


def main() -> int:
    parser = argparse.ArgumentParser(description="Collect Rust supply-chain security & SBOM evidence")
    parser.add_argument("--output", required=True, help="Path to output security.json")
    parser.add_argument("--sbom-output", required=True, help="Path to output CycloneDX SBOM JSON")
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

    vulns_found = 0
    audit_warnings = 0
    cargo_deny_passed = False
    rsa_absent_from_graph = False

    # 1. Enforce strict advisory ignore allowlists in .cargo/audit.toml (ZERO ignores) & deny.toml (informational unmaintained only)
    #    AND verify `rsa` is strictly absent from the compiled dependency graph.
    rc_tree, out_tree, err_tree, dur_tree = run_cmd(
        ["cargo", "tree", "--locked", "--workspace", "--target", "all", "--prefix", "none", "--format", "{p}"],
        cwd=root,
    )
    rsa_absent_from_graph = rc_tree == 0 and not any(
        ln.strip().split(" ", 1)[0] == "rsa" for ln in out_tree.splitlines() if ln.strip()
    )
    approved_unmaintained_ignores = {
        "RUSTSEC-2026-0543",
        "RUSTSEC-2026-0555",
        "RUSTSEC-2024-0449",
    }
    ignore_policy_ok = True
    try:
        audit_cfg_path = root / ".cargo" / "audit.toml"
        audit_ignores = set()
        if audit_cfg_path.is_file():
            audit_cfg = tomllib.loads(audit_cfg_path.read_text(encoding="utf-8"))
            audit_ignores = set(audit_cfg.get("advisories", {}).get("ignore", []) or [])
        if audit_ignores:
            ignore_policy_ok = False
            errors.append(f"Unapproved advisory ignore(s) in .cargo/audit.toml: {sorted(audit_ignores)}")

        deny_cfg_path = root / "deny.toml"
        deny_cfg = tomllib.loads(deny_cfg_path.read_text(encoding="utf-8"))
        raw_deny_ignores = list(deny_cfg.get("advisories", {}).get("ignore", []) or [])
        deny_ignore_ids = set()
        for item in raw_deny_ignores:
            if isinstance(item, str):
                deny_ignore_ids.add(item)
            elif isinstance(item, dict) and "id" in item:
                deny_ignore_ids.add(str(item["id"]))
            else:
                ignore_policy_ok = False
                errors.append(f"Unsupported deny.toml advisory ignore entry: {item!r}")
        unapproved_deny = sorted(deny_ignore_ids - approved_unmaintained_ignores)
        if unapproved_deny:
            ignore_policy_ok = False
            errors.append(f"Unapproved advisory ignore(s) in deny.toml: {unapproved_deny}")
    except Exception as exc:
        ignore_policy_ok = False
        errors.append(f"Failed parsing .cargo/audit.toml or deny.toml: {exc}")

    if not rsa_absent_from_graph:
        errors.append(
            f"rsa unexpectedly present in active dependency graph (cannot justify RUSTSEC-2023-0071 ignore): "
            f"{(out_tree + err_tree).strip()[:300]}"
        )
    checks.append(
        {
            "id": "verify_rsa_uncompiled",
            "status": "PASS" if (rsa_absent_from_graph and ignore_policy_ok) else "FAIL",
            "duration_ms": dur_tree,
            "details": {
                "rsa_absent_from_graph": rsa_absent_from_graph,
                "ignore_policy_ok": ignore_policy_ok,
            },
        }
    )

    # 2. cargo audit --json (honors .cargo/audit.toml)
    if not shutil.which("cargo-audit"):
        errors.append("cargo-audit not found on PATH")
        checks.append({"id": "cargo_audit", "status": "FAIL", "duration_ms": 0.0, "details": {"missing": True}})
    else:
        rc, out, err, dur = run_cmd(["cargo", "audit", "--json"], cwd=root)
        audit_ok = False
        try:
            data = json.loads(out)
            vulns = data.get("vulnerabilities", {}) or {}
            vulns_found = int(vulns.get("count", 0))
            warnings_map = data.get("warnings", {}) or {}
            audit_warnings = sum(len(v) for v in warnings_map.values() if isinstance(v, list))
            audit_ok = rc == 0 and vulns_found == 0
            if vulns_found > 0:
                vuln_ids = [
                    str((v.get("advisory") or {}).get("id", "unknown"))
                    for v in (vulns.get("list") or [])
                    if isinstance(v, dict)
                ]
                errors.append(f"cargo-audit detected {vulns_found} vulnerabilities: {vuln_ids}")
            elif rc != 0:
                errors.append(f"cargo-audit exited {rc}: {err.strip()[:300]}")
        except json.JSONDecodeError as exc:
            errors.append(f"Failed parsing cargo-audit JSON (rc={rc}): {exc} {err.strip()[:300]}")
        checks.append(
            {
                "id": "cargo_audit",
                "status": "PASS" if audit_ok else "FAIL",
                "duration_ms": dur,
                "details": {"vulnerabilities_found": vulns_found, "warnings": audit_warnings},
            }
        )

    # 3. cargo deny check
    if not shutil.which("cargo-deny"):
        errors.append("cargo-deny not found on PATH")
        checks.append({"id": "cargo_deny", "status": "FAIL", "duration_ms": 0.0, "details": {"missing": True}})
    else:
        rc, out, err, dur = run_cmd(
            ["cargo", "deny", "check", "advisories", "bans", "licenses", "sources"], cwd=root
        )
        cargo_deny_passed = rc == 0
        if not cargo_deny_passed:
            errors.append(f"cargo-deny failed (rc={rc}): {(err or out).strip()[:1200]}")
        checks.append(
            {
                "id": "cargo_deny",
                "status": "PASS" if cargo_deny_passed else "FAIL",
                "duration_ms": dur,
                "details": {"exit_code": rc},
            }
        )

    # 4. Deterministic CycloneDX 1.5 SBOM from Cargo.lock
    t0 = time.perf_counter()
    sbom_path = Path(args.sbom_output).resolve()
    sbom_info = generate_cyclonedx_from_cargo_lock(root / "Cargo.lock", sbom_path, git_sha)
    sbom_ok = sbom_info["component_count"] > 0 and len(sbom_info["sha256"]) == 64
    if not sbom_ok:
        errors.append("CycloneDX SBOM generation produced 0 components")
    artifacts.append(make_artifact_record(root, sbom_path, name="cobordum-cyclonedx.json"))
    checks.append(
        {
            "id": "cyclonedx_sbom",
            "status": "PASS" if sbom_ok else "FAIL",
            "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "details": {
                "component_count": sbom_info["component_count"],
                "sha256": sbom_info["sha256"],
            },
        }
    )

    metrics = {
        "rsa_absent_from_graph": rsa_absent_from_graph,
        "vulnerabilities_found": vulns_found,
        "audit_warnings": audit_warnings,
        "cargo_deny_passed": cargo_deny_passed,
        "sbom_component_count": sbom_info["component_count"],
        "sbom_sha256": sbom_info["sha256"],
    }

    envelope = build_suite_envelope(
        suite="security",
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
        f"[security] status={envelope['status']} vulns={vulns_found} "
        f"deny={cargo_deny_passed} rsa_absent={rsa_absent_from_graph} "
        f"sbom_components={sbom_info['component_count']}"
    )
    return 0 if envelope["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
