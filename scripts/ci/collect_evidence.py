#!/usr/bin/env python3
"""Aggregate per-job evidence JSON suites into a tamper-evident evidence-manifest.json."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Any, Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parent))
from evidence_lib import (  # noqa: E402
    SCHEMA_VERSION,
    compute_manifest_fingerprint,
    detect_git_metadata,
    read_json,
    redact_secrets,
    repo_root,
    sha256_file,
    utc_now_iso,
    write_json,
)
from verify_evidence import verify_manifest  # noqa: E402


def rel_or_name(path: Path, bundle_root: Path) -> str:
    try:
        return path.resolve().relative_to(bundle_root.resolve()).as_posix()
    except ValueError:
        return path.name


def main() -> int:
    parser = argparse.ArgumentParser(description="Aggregate evidence JSON suites into evidence-manifest.json")
    parser.add_argument("--input-dir", required=True, help="Directory containing suite *.json files")
    parser.add_argument("--output-manifest", required=True, help="Output path for evidence-manifest.json")
    parser.add_argument("--mode", required=True, choices=("local", "pr", "main", "release"))
    parser.add_argument("--git-sha", default=None)
    parser.add_argument("--git-ref", default=None)
    parser.add_argument("--workflow-run-id", default=os.environ.get("GITHUB_RUN_ID", "local"))
    parser.add_argument("--expected-binary-targets", default="")
    parser.add_argument("--local-checkout", choices=("clean", "modified", "unknown"))
    args = parser.parse_args()
    if args.local_checkout and args.mode != "local":
        parser.error("--local-checkout applies only to local evidence")

    root = repo_root()
    git_sha, git_ref = detect_git_metadata(root, args.git_sha, args.git_ref)
    input_dir = Path(args.input_dir).resolve()
    output_manifest = Path(args.output_manifest).resolve()
    bundle_root = output_manifest.parent

    suite_entries: List[Dict[str, Any]] = []

    if input_dir.is_dir():
        for json_path in sorted(input_dir.rglob("*.json")):
            if json_path.resolve() == output_manifest:
                continue
            rel_file = rel_or_name(json_path, bundle_root)
            try:
                data = read_json(json_path)
                if not isinstance(data, dict):
                    raise ValueError("Suite JSON root must be an object")
            except Exception as exc:
                suite_entries.append(
                    {
                        "suite": json_path.stem,
                        "file": rel_file,
                        "sha256": sha256_file(json_path),
                        "size_bytes": json_path.stat().st_size,
                        "status": "FAIL",
                        "git_sha": "",
                        "duration_ms": 0.0,
                        "checks_passed": 0,
                        "checks_total": 0,
                        "parse_error": redact_secrets(str(exc)),
                    }
                )
                continue

            checks = data.get("checks", [])
            if not isinstance(checks, list):
                checks = []
            checks_passed = sum(1 for c in checks if isinstance(c, dict) and c.get("status") == "PASS")
            status = str(data.get("status", "FAIL"))

            suite_entries.append(
                {
                    "suite": str(data.get("suite", json_path.stem)),
                    "file": rel_file,
                    "sha256": sha256_file(json_path),
                    "size_bytes": json_path.stat().st_size,
                    "status": status,
                    "git_sha": str(data.get("git_sha", "")),
                    "duration_ms": float(data.get("duration_ms", 0.0)),
                    "checks_passed": checks_passed,
                    "checks_total": len(checks),
                }
            )

    suite_entries.sort(key=lambda s: s["suite"])
    manifest: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "mode": args.mode,
        "verdict": "PASS",
        "git_sha": git_sha,
        "git_ref": git_ref,
        "workflow_run_id": args.workflow_run_id,
        "generated_at_utc": utc_now_iso(),
        "suite_count": len(suite_entries),
        "suites": suite_entries,
    }
    if args.mode == "local":
        manifest["local_checkout"] = args.local_checkout or "unknown"
    manifest["manifest_fingerprint_sha256"] = compute_manifest_fingerprint(manifest)
    violations = verify_manifest(
        manifest, bundle_root, mode=args.mode,
        expected_binary_targets=[t.strip() for t in args.expected_binary_targets.split(",") if t.strip()],
    )
    if violations:
        # Keep collecting diagnostics, but never publish a PASS before the gate checks the bundle.
        manifest["verdict"] = "FAIL"
        manifest["verification_errors"] = [redact_secrets(v) for v in violations]
        manifest["manifest_fingerprint_sha256"] = compute_manifest_fingerprint(manifest)
    write_json(output_manifest, manifest)
    print(
        f"[collect_evidence] mode={args.mode} verdict={manifest['verdict']} "
        f"suites={len(suite_entries)} fingerprint={manifest['manifest_fingerprint_sha256'][:16]}..."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
