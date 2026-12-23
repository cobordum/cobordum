#!/usr/bin/env python3
"""Render tamper-evident Cobordum CI/CD evidence bundle into GitHub Flavored Markdown."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any, Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parent))
from evidence_lib import is_safe_relative_path, read_json, redact_secrets  # noqa: E402


def key_metrics_summary(suite: str, metrics: Dict[str, Any]) -> str:
    if suite == "rust-quality":
        tests = metrics.get("tests", {}) or {}
        return (
            f"tests: {tests.get('total_passed', 0)} passed / {tests.get('total_failed', 0)} failed, "
            f"unsafe: {metrics.get('unsafe_occurrences_found', '?')}"
        )
    if suite == "formal-proofs":
        review = metrics.get("review")
        supplemental = ""
        if isinstance(review, dict):
            models, rows = review.get("models"), review.get("rust_comparisons")
            if isinstance(models, dict) and isinstance(rows, dict):
                unsat = sum(m["unsat"] for m in models.values() if isinstance(m, dict) and type(m.get("unsat")) is int)
                comparisons = sum(r for r in rows.values() if type(r) is int)
                supplemental = f", review: {unsat} unsat in {len(models)} files, {comparisons:,} Rust comparisons"
        return (
            f"Z3: {metrics.get('unsat_count', 0)}/{metrics.get('total_theorems', 0)} unsat "
            f"({metrics.get('proof_files', 0)} files){supplemental}"
        )
    if suite == "infra-contracts":
        oa = metrics.get("openapi", {}) or {}
        ovs = metrics.get("kustomize_overlays", {}) or {}
        return (
            f"k8s overlays: {len(ovs)}, OpenAPI {oa.get('openapi_version', '?')}: "
            f"{oa.get('operation_count', 0)} ops, examples: {len(metrics.get('examples_validated', []))}"
        )
    if suite == "postgres-integration":
        pools = metrics.get("pool_tests")
        passed = pools.get("passed") if isinstance(pools, dict) else None
        inventory = f", pool tests passed={len(passed)}" if isinstance(passed, list) else ""
        return (
            f"PG migrate x2, isolated404={metrics.get('public_metrics_isolated_404')}, "
            f"audit_valid={metrics.get('audit_verify_valid')}{inventory}"
        )
    if suite.startswith("binary-"):
        size_mb = round(int(metrics.get("cobordum_size_bytes", 0)) / (1024 * 1024), 1)
        if metrics.get("executed") is False:
            return f"{size_mb} MiB, not run: static checks only"
        return (
            f"{metrics.get('cobordum_version', '?')}, {size_mb} MiB, "
            f"http={metrics.get('http_checks_passed')}, audit={metrics.get('audit_verify_valid')}"
        )
    if suite == "container" or suite.startswith("container-"):
        ghcr = metrics.get("ghcr", {}) or {}
        trivy = metrics.get("trivy") or {}
        parts = []
        if metrics.get("non_root_uid", -1) != -1:
            parts.append(f"uid={metrics.get('non_root_uid')}")
            parts.append(f"audit={metrics.get('audit_verify_valid')}")
        if isinstance(trivy, dict) and "critical" in trivy:
            parts.append(f"trivy C/H={trivy.get('critical', 0)}/{trivy.get('high', 0)}")
        if ghcr.get("pushed"):
            plats = ",".join(ghcr.get("verified_platforms", []))
            parts.append(f"GHCR pushed ({plats})")
        return ", ".join(parts) or "verified"
    if suite == "security":
        return (
            f"vulns={metrics.get('vulnerabilities_found', '?')}, "
            f"deny={metrics.get('cargo_deny_passed')}, SBOM={metrics.get('sbom_component_count', 0)} pkgs"
        )
    return "ok"


def render_markdown(manifest_path: Path, max_bytes: int = 60000) -> str:
    manifest = read_json(manifest_path)
    bundle_root = manifest_path.parent
    verdict = manifest.get("verdict", "FAIL")
    badge = "PASS" if verdict == "PASS" else "FAIL"
    git_sha = str(manifest.get("git_sha", ""))
    local = manifest.get("mode") == "local"
    commit_label = "Base commit" if local else "Commit"

    lines: List[str] = [
        f"## Cobordum CI/CD Evidence Report — `{badge}`",
        "",
        f"- **Mode**: `{manifest.get('mode')}`",
        f"- **{commit_label}**: `{git_sha[:12]}` (`{git_sha}`)",
        *([f"- **Local checkout**: `{manifest.get('local_checkout', 'unknown')}`"] if local else []),
        f"- **Ref**: `{manifest.get('git_ref')}`",
        f"- **Workflow Run**: `{manifest.get('workflow_run_id')}`",
        f"- **Generated (UTC)**: `{manifest.get('generated_at_utc')}`",
        f"- **Manifest Fingerprint (SHA-256)**: `{manifest.get('manifest_fingerprint_sha256')}`",
        "",
        "### Verification Suites",
        "",
        "| Suite | Status | Checks | Key Metrics | Duration | Suite SHA-256 |",
        "|---|:---:|:---:|---|---:|---|",
    ]

    binary_rows: List[str] = []
    ghcr_section: List[str] = []
    failures: List[str] = [f"- {error}" for error in manifest.get("verification_errors", [])]

    for entry in manifest.get("suites", []):
        suite_name = str(entry.get("suite", ""))
        rel_file = str(entry.get("file", ""))
        safe_path = is_safe_relative_path(bundle_root, rel_file)
        suite_data: Dict[str, Any] = {}
        if safe_path is not None and safe_path.is_file():
            try:
                loaded = read_json(safe_path)
                if isinstance(loaded, dict):
                    suite_data = loaded
            except Exception:
                suite_data = {}

        metrics = suite_data.get("metrics", {}) if isinstance(suite_data, dict) else {}
        status = str(entry.get("status", "FAIL"))
        dur_s = round(float(entry.get("duration_ms", 0.0)) / 1000.0, 2)
        sha_short = str(entry.get("sha256", ""))[:12]
        chk_str = f"{entry.get('checks_passed', 0)}/{entry.get('checks_total', 0)}"
        summary = key_metrics_summary(suite_name, metrics)
        lines.append(f"| `{suite_name}` | **{status}** | {chk_str} | {summary} | {dur_s}s | `{sha_short}` |")

        if status != "PASS":
            if entry.get("parse_error"):
                failures.append(f"- **`{suite_name}`**: parse error: {entry.get('parse_error')}")
            for err in (suite_data.get("errors", []) or []):
                failures.append(f"- **`{suite_name}`**: {err}")

        if suite_name.startswith("binary-"):
            target = metrics.get("target", suite_name.removeprefix("binary-"))
            ran = metrics.get("executed") is not False
            binary_rows.append(
                f"| `{target}` | `{str(metrics.get('cobordum_sha256', ''))[:16]}` | "
                f"`{str(metrics.get('daemon_sha256', ''))[:16]}` | "
                f"{metrics.get('http_checks_passed') if ran else 'not run'} | "
                f"{metrics.get('audit_verify_valid') if ran else 'not run'} |"
            )

        if suite_name == "container":
            ghcr = metrics.get("ghcr", {}) or {}
            if ghcr.get("pushed"):
                ghcr_section.extend(
                    [
                        "",
                        "### Published Container Image (GHCR)",
                        "",
                        f"- **Image**: `{ghcr.get('image')}`",
                        f"- **Multi-Arch Digest**: `{ghcr.get('digest')}`",
                        f"- **Platforms**: `{', '.join(ghcr.get('verified_platforms', []))}`",
                        f"- **Release Tags** (applied after the CD evidence gate): {', '.join(f'`{t}`' for t in ghcr.get('tags', []))}",
                    ]
                )

    if binary_rows:
        lines.extend(
            [
                "",
                "### Multi-OS Binary Verification Digests",
                "",
                "| Target | `cobordum` SHA-256 | `cobordum-daemon` SHA-256 | Live HTTP/Metrics | PQC Audit Verify |",
                "|---|---|---|:---:|:---:|",
                *binary_rows,
            ]
        )

    if ghcr_section:
        lines.extend(ghcr_section)

    if failures:
        lines.extend(["", "### Failures Detected", "", *failures])

    lines.append("")
    rendered = redact_secrets("\n".join(lines))
    encoded = rendered.encode("utf-8")
    if len(encoded) > max_bytes:
        footer = "\n\n_(Truncated to fit GitHub summary size limit; inspect full `evidence-manifest.json` artifact.)_\n"
        budget = max(0, max_bytes - len(footer.encode("utf-8")))
        rendered = encoded[:budget].decode("utf-8", errors="ignore") + footer
    return rendered


def main() -> int:
    parser = argparse.ArgumentParser(description="Render Cobordum evidence manifest to Markdown")
    parser.add_argument("--manifest", required=True, help="Path to evidence-manifest.json")
    parser.add_argument("--output-md", required=True, help="Output Markdown file path")
    parser.add_argument("--append-to", default=None, help="Optional file (e.g. $GITHUB_STEP_SUMMARY) to append to")
    parser.add_argument("--max-bytes", type=int, default=60000)
    args = parser.parse_args()

    md = render_markdown(Path(args.manifest), max_bytes=args.max_bytes)
    out_path = Path(args.output_md)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(md, encoding="utf-8")

    if args.append_to:
        append_path = Path(args.append_to)
        with append_path.open("a", encoding="utf-8") as fh:
            fh.write(md)
            if not md.endswith("\n"):
                fh.write("\n")

    print(f"[render_evidence_summary] wrote {len(md.encode('utf-8'))} bytes to {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
