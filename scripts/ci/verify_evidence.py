#!/usr/bin/env python3
"""Fail-closed verifier for Cobordum CI/CD evidence bundles (schema v1.0.0)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent))
from evidence_lib import (  # noqa: E402
    EXPECTED_WORKSPACE_CRATES,
    GIT_SHA_RE,
    ISO_UTC_RE,
    SCHEMA_VERSION,
    SHA256_RE,
    compute_manifest_fingerprint,
    is_safe_relative_path,
    sha256_file,
)

REQUIRED_SUITES_BY_MODE: Dict[str, List[str]] = {
    "local": ["rust-quality", "formal-proofs", "infra-contracts"],
    "pr": ["rust-quality", "formal-proofs", "infra-contracts", "postgres-integration", "security", "container"],
    "main": ["rust-quality", "formal-proofs", "infra-contracts", "postgres-integration", "security", "container"],
    "release": ["rust-quality", "formal-proofs", "infra-contracts", "postgres-integration", "security", "container"],
}

REQUIRED_CHECK_IDS: Dict[str, List[str]] = {
    "rust-quality": [
        "rustfmt",
        "clippy",
        "hexagonal_domain_purity",
        "unsafe_code_forbid",
        "cargo_test_compile_all",
        "cargo_test_workspace",
    ],
    "formal-proofs": ["z3_run_proofs", "formal_evidence_integrity"],
    "infra-contracts": ["kustomize_k8s_contracts", "openapi_contract", "examples_manifest_validation"],
    "postgres-integration": [
        "postgres_migrate_first",
        "postgres_migrate_idempotent",
        "audit_verify_fail_closed_without_pqc_key",
        "postgres_live_api_and_metrics_isolation",
        "audit_verify_readonly_pqc_pubkey",
    ],
    "security": ["verify_rsa_uncompiled", "cargo_audit", "cargo_deny", "cyclonedx_sbom"],
}


def verify_trivy_dict(suite_name: str, trivy: Any, errors: List[str], *, required: bool) -> None:
    if not isinstance(trivy, dict):
        if required:
            errors.append(f"[{suite_name}] missing required Trivy scan metrics")
        return
    if int(trivy.get("critical", 1)) != 0:
        errors.append(f"[{suite_name}] Trivy critical vulnerabilities={trivy.get('critical')} must be 0")
    if int(trivy.get("high", 1)) != 0:
        errors.append(f"[{suite_name}] Trivy high vulnerabilities={trivy.get('high')} must be 0")
    if int(trivy.get("secrets", 0)) != 0:
        errors.append(f"[{suite_name}] Trivy secrets={trivy.get('secrets')} must be 0")
    if not SHA256_RE.match(str(trivy.get("report_sha256", ""))):
        errors.append(f"[{suite_name}] invalid trivy.report_sha256")


def verify_container_runtime_invariants(suite_name: str, metrics: Dict[str, Any], errors: List[str]) -> None:
    if int(metrics.get("non_root_uid", 0)) != 65532:
        errors.append(f"[{suite_name}] non_root_uid must be 65532, got {metrics.get('non_root_uid')}")
    if str(metrics.get("config_user", "")).strip() in ("", "0", "0:0", "root", "root:root"):
        errors.append(f"[{suite_name}] config_user must be non-root, got {metrics.get('config_user')!r}")
    if metrics.get("distroless_no_shell") is not True:
        errors.append(f"[{suite_name}] distroless_no_shell must be true")
    if metrics.get("public_metrics_isolated_404") is not True:
        errors.append(f"[{suite_name}] public_metrics_isolated_404 must be true")
    if metrics.get("audit_verify_fail_closed_rejected") is not True:
        errors.append(f"[{suite_name}] audit_verify_fail_closed_rejected must be true")
    if metrics.get("audit_verify_valid") is not True:
        errors.append(f"[{suite_name}] audit_verify_valid must be true")
    if metrics.get("graceful_sigterm_exit_zero") is not True:
        errors.append(f"[{suite_name}] graceful_sigterm_exit_zero must be true")


def verify_suite_domain_invariants(
    suite_name: str, data: Dict[str, Any], mode: str, errors: List[str]
) -> None:
    metrics = data.get("metrics", {})
    if not isinstance(metrics, dict):
        errors.append(f"[{suite_name}] metrics must be a JSON object")
        return

    check_ids = {str(c.get("id", "")) for c in (data.get("checks") or []) if isinstance(c, dict)}
    for req_chk in REQUIRED_CHECK_IDS.get(suite_name, []):
        if req_chk not in check_ids:
            errors.append(f"[{suite_name}] missing required check id: {req_chk}")

    if suite_name == "rust-quality":
        tests = metrics.get("tests", {}) or {}
        if int(metrics.get("unsafe_occurrences_found", -1)) != 0:
            errors.append(f"[rust-quality] unsafe_occurrences_found must be 0, got {metrics.get('unsafe_occurrences_found')}")
        if int(metrics.get("unsafe_code_forbid_crates", 0)) < len(EXPECTED_WORKSPACE_CRATES):
            errors.append(f"[rust-quality] unsafe_code_forbid_crates < {len(EXPECTED_WORKSPACE_CRATES)}")
        if int(tests.get("total_passed", 0)) <= 0:
            errors.append("[rust-quality] tests.total_passed must be > 0")
        if int(tests.get("total_failed", -1)) != 0:
            errors.append(f"[rust-quality] tests.total_failed must be 0, got {tests.get('total_failed')}")
        by_crate = tests.get("by_crate", {}) or {}
        for crate in EXPECTED_WORKSPACE_CRATES:
            if crate not in by_crate:
                errors.append(f"[rust-quality] missing crate in tests.by_crate: {crate}")
            else:
                ci = by_crate[crate]
                if int(ci.get("exit_code", 0)) != 0 or int(ci.get("failed", 0)) != 0:
                    errors.append(f"[rust-quality] crate {crate} failed tests: {ci}")

    elif suite_name == "formal-proofs":
        proof_files = int(metrics.get("proof_files", 0))
        total_theorems = int(metrics.get("total_theorems", 0))
        unsat_count = int(metrics.get("unsat_count", 0))
        sat_count = int(metrics.get("sat_count", -1))
        unknown_count = int(metrics.get("unknown_count", -1))
        error_count = int(metrics.get("error_count", -1))
        if proof_files < 9:
            errors.append(f"[formal-proofs] proof_files={proof_files} < 9")
        if total_theorems < 67:
            errors.append(f"[formal-proofs] total_theorems={total_theorems} < 67")
        if unsat_count != total_theorems or sat_count != 0 or unknown_count != 0 or error_count != 0:
            errors.append(
                f"[formal-proofs] theorem invariant violation: unsat={unsat_count}/{total_theorems}, "
                f"sat={sat_count}, unknown={unknown_count}, error={error_count}"
            )
        if not SHA256_RE.match(str(metrics.get("formal_evidence_sha256", ""))):
            errors.append("[formal-proofs] invalid formal_evidence_sha256")
        proof_digests = metrics.get("proof_digests", {}) or {}
        if len(proof_digests) != proof_files:
            errors.append(f"[formal-proofs] proof_digests count={len(proof_digests)} != proof_files={proof_files}")
        if "proof_09_open_factory.smt2" not in proof_digests:
            errors.append("[formal-proofs] missing required proof_09_open_factory.smt2 in proof_digests")
        digest_unsat_sum = 0
        for fname, info in proof_digests.items():
            if (
                not isinstance(info, dict)
                or info.get("status") != "PASS"
                or not SHA256_RE.match(str(info.get("sha256", "")))
                or int(info.get("expected_check_sats", 0)) <= 0
                or int(info.get("unsat_count", -1)) != int(info.get("expected_check_sats", 0))
            ):
                errors.append(f"[formal-proofs] invalid proof_digest entry for {fname}")
            else:
                digest_unsat_sum += int(info.get("unsat_count", 0))
        if digest_unsat_sum != total_theorems or digest_unsat_sum != unsat_count:
            errors.append(
                f"[formal-proofs] proof_digests unsat sum={digest_unsat_sum} != total_theorems={total_theorems}"
            )

    elif suite_name == "infra-contracts":
        overlays = metrics.get("kustomize_overlays", {}) or {}
        for req_ov in ("base", "local-kind", "production", "gateway-api"):
            ov = overlays.get(req_ov)
            if not isinstance(ov, dict):
                errors.append(f"[infra-contracts] missing overlay: {req_ov}")
                continue
            if int(ov.get("nginx_matches", 1)) != 0:
                errors.append(f"[infra-contracts] overlay {req_ov} has nginx_matches={ov.get('nginx_matches')}")
            if ov.get("hardened_security_context") is not True:
                errors.append(f"[infra-contracts] overlay {req_ov} missing hardened_security_context=true")
            if ov.get("routing_exposes_metrics") is not False:
                errors.append(f"[infra-contracts] overlay {req_ov} exposes metrics via routing")
        gw = overlays.get("gateway-api", {}) or {}
        if int(gw.get("ingress_count", 1)) != 0 or int(gw.get("httproute_count", 0)) < 1:
            errors.append("[infra-contracts] gateway-api contract violated (ingress!=0 or httproute<1)")
        prod = overlays.get("production", {}) or {}
        if prod.get("dual_sandbox") is not True or prod.get("direct_worker_removed") is not True:
            errors.append("[infra-contracts] production dual-sandbox contract violated")

        oa = metrics.get("openapi", {}) or {}
        if int(oa.get("path_count", 0)) < 50 or int(oa.get("operation_count", 0)) < 150:
            errors.append("[infra-contracts] OpenAPI route counts below threshold")
        if int(oa.get("duplicate_paths", 1)) != 0 or int(oa.get("unresolved_refs", 1)) != 0:
            errors.append("[infra-contracts] OpenAPI has duplicate paths or unresolved $refs")

        examples = metrics.get("examples_validated", []) or []
        if len(examples) < 7 or not all(
            isinstance(e, dict)
            and e.get("valid") is True
            and SHA256_RE.match(str(e.get("hash", "")))
            for e in examples
        ):
            errors.append("[infra-contracts] examples_validated must contain >= 7 valid manifests with SHA-256 hashes")
        if not any(
            isinstance(e, dict)
            and e.get("file") == "examples/open-factory"
            and e.get("kind") == "factory"
            and e.get("valid") is True
            for e in examples
        ):
            errors.append("[infra-contracts] examples_validated missing valid examples/open-factory (kind=factory)")

    elif suite_name == "postgres-integration":
        if int(metrics.get("healthz_status", 0)) != 200:
            errors.append(f"[postgres-integration] healthz_status={metrics.get('healthz_status')} != 200")
        if metrics.get("readyz_pqc_signer") != "Ed25519+ML-DSA-65":
            errors.append(f"[postgres-integration] readyz_pqc_signer={metrics.get('readyz_pqc_signer')!r} invalid")
        if int(metrics.get("openapi_bytes", 0)) <= 0 or int(metrics.get("internal_metrics_lines", 0)) <= 0:
            errors.append("[postgres-integration] openapi_bytes and internal_metrics_lines must be > 0")
        if metrics.get("public_metrics_isolated_404") is not True:
            errors.append("[postgres-integration] public_metrics_isolated_404 must be true")
        if metrics.get("audit_verify_fail_closed_rejected") is not True:
            errors.append("[postgres-integration] audit_verify_fail_closed_rejected must be true")
        if metrics.get("audit_verify_valid") is not True:
            errors.append("[postgres-integration] audit_verify_valid must be true")

    elif suite_name.startswith("binary-"):
        expected_target = suite_name.removeprefix("binary-")
        if metrics.get("target") != expected_target:
            errors.append(f"[{suite_name}] target={metrics.get('target')!r} != {expected_target!r}")
        if not SHA256_RE.match(str(metrics.get("cobordum_sha256", ""))):
            errors.append(f"[{suite_name}] invalid cobordum_sha256")
        if not SHA256_RE.match(str(metrics.get("daemon_sha256", ""))):
            errors.append(f"[{suite_name}] invalid daemon_sha256")
        if int(metrics.get("cobordum_size_bytes", 0)) <= 0 or int(metrics.get("daemon_size_bytes", 0)) <= 0:
            errors.append(f"[{suite_name}] binary size_bytes must be > 0")
        if not str(metrics.get("cobordum_version", "")).startswith("cobordum "):
            errors.append(f"[{suite_name}] missing cobordum_version")
        if not str(metrics.get("daemon_version", "")).startswith("cobordum-daemon "):
            errors.append(f"[{suite_name}] missing daemon_version")
        if expected_target.endswith("-musl") and metrics.get("static_musl_verified") is not True:
            errors.append(f"[{suite_name}] static_musl_verified must be true for musl target")
        if mode in ("main", "release"):
            if not SHA256_RE.match(str(metrics.get("archive_sha256", ""))) or int(metrics.get("archive_size_bytes", 0)) <= 0:
                errors.append(f"[{suite_name}] archive_sha256 and archive_size_bytes required in {mode} mode")
        if metrics.get("http_checks_passed") is not True:
            errors.append(f"[{suite_name}] http_checks_passed must be true")
        if metrics.get("public_metrics_isolated_404") is not True:
            errors.append(f"[{suite_name}] public_metrics_isolated_404 must be true")
        if metrics.get("audit_verify_valid") is not True:
            errors.append(f"[{suite_name}] audit_verify_valid must be true")
        if metrics.get("daemon_lifecycle_verified") is not True:
            errors.append(f"[{suite_name}] daemon_lifecycle_verified must be true")

    elif suite_name.startswith("container-"):
        verify_container_runtime_invariants(suite_name, metrics, errors)
        verify_trivy_dict(suite_name, metrics.get("trivy"), errors, required=True)

    elif suite_name == "container":
        ghcr = metrics.get("ghcr", {}) or {}
        if mode == "pr":
            # PR mode MUST run full container runtime E2E + Trivy, and MUST NEVER push to GHCR
            verify_container_runtime_invariants(suite_name, metrics, errors)
            verify_trivy_dict(suite_name, metrics.get("trivy"), errors, required=True)
            if ghcr.get("pushed") is not False:
                errors.append("[container] ghcr.pushed must be false in pr mode")
        elif mode in ("main", "release"):
            if metrics.get("non_root_uid", -1) != -1:
                verify_container_runtime_invariants(suite_name, metrics, errors)
            verify_trivy_dict(suite_name, metrics.get("trivy"), errors, required=True)
            if ghcr.get("pushed") is not True:
                errors.append(f"[container] ghcr.pushed must be true in {mode} mode")
            digest = str(ghcr.get("digest", ""))
            if not digest.startswith("sha256:") or not SHA256_RE.match(digest.removeprefix("sha256:")):
                errors.append(f"[container] invalid ghcr.digest in {mode} mode: {digest!r}")
            verified_plats = set(ghcr.get("verified_platforms", []) or [])
            for req_plat in ("linux/amd64", "linux/arm64"):
                if req_plat not in verified_plats:
                    errors.append(f"[container] GHCR multi-arch manifest missing {req_plat}")
        else:
            if metrics.get("non_root_uid", -1) != -1:
                verify_container_runtime_invariants(suite_name, metrics, errors)
            verify_trivy_dict(suite_name, metrics.get("trivy"), errors, required=False)

    elif suite_name == "security":
        if metrics.get("rsa_absent_from_graph") is not True:
            errors.append("[security] rsa_absent_from_graph must be true")
        if int(metrics.get("vulnerabilities_found", 1)) != 0:
            errors.append(f"[security] vulnerabilities_found={metrics.get('vulnerabilities_found')} must be 0")
        if metrics.get("cargo_deny_passed") is not True:
            errors.append("[security] cargo_deny_passed must be true")
        if int(metrics.get("sbom_component_count", 0)) <= 0:
            errors.append("[security] sbom_component_count must be > 0")
        if not SHA256_RE.match(str(metrics.get("sbom_sha256", ""))):
            errors.append("[security] invalid sbom_sha256")


def verify_bundle(
    manifest_path: Path,
    *,
    mode: str,
    expected_git_sha: Optional[str] = None,
    expected_binary_targets: Sequence[str] = (),
) -> List[str]:
    errors: List[str] = []
    if not manifest_path.is_file():
        return [f"Evidence manifest not found: {manifest_path}"]

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return [f"Failed parsing evidence manifest JSON: {exc}"]

    if not isinstance(manifest, dict):
        return ["Evidence manifest root must be a JSON object"]

    if manifest.get("schema_version") != SCHEMA_VERSION:
        errors.append(f"Unsupported schema_version: {manifest.get('schema_version')!r}")
    if manifest.get("mode") != mode:
        errors.append(f"Manifest mode={manifest.get('mode')!r} != required mode={mode!r}")
    if manifest.get("verdict") != "PASS":
        errors.append(f"Manifest verdict={manifest.get('verdict')!r} != 'PASS'")

    manifest_sha = str(manifest.get("git_sha", ""))
    if not GIT_SHA_RE.match(manifest_sha):
        errors.append(f"Invalid manifest git_sha: {manifest_sha!r}")
    if mode in ("pr", "main", "release") and manifest_sha == "0" * 40:
        errors.append(f"Zero placeholder git_sha forbidden in {mode} mode")
    if expected_git_sha and manifest_sha != expected_git_sha:
        errors.append(f"Manifest git_sha={manifest_sha} != expected_git_sha={expected_git_sha}")

    if not ISO_UTC_RE.match(str(manifest.get("generated_at_utc", ""))):
        errors.append(f"Invalid manifest generated_at_utc: {manifest.get('generated_at_utc')!r}")

    expected_fp = compute_manifest_fingerprint(manifest)
    if manifest.get("manifest_fingerprint_sha256") != expected_fp:
        errors.append(
            f"Manifest fingerprint mismatch: recorded={manifest.get('manifest_fingerprint_sha256')} "
            f"computed={expected_fp}"
        )

    suites_list = manifest.get("suites")
    if not isinstance(suites_list, list) or len(suites_list) == 0:
        errors.append("Manifest contains no suites")
        return errors

    if int(manifest.get("suite_count", -1)) != len(suites_list):
        errors.append(f"Manifest suite_count={manifest.get('suite_count')} != len(suites)={len(suites_list)}")

    bundle_root = manifest_path.parent
    seen_suites: Dict[str, Dict[str, Any]] = {}
    referenced_suite_paths: set[Path] = set()

    for entry in suites_list:
        if not isinstance(entry, dict):
            errors.append("Non-object suite entry in manifest")
            continue
        suite_name = str(entry.get("suite", ""))
        rel_file = str(entry.get("file", ""))
        recorded_sha = str(entry.get("sha256", ""))

        if not suite_name:
            errors.append("Empty suite name in manifest")
            continue
        if suite_name in seen_suites:
            errors.append(f"Duplicate suite entry: {suite_name}")
            continue
        if entry.get("status") != "PASS":
            errors.append(f"[{suite_name}] Manifest entry status={entry.get('status')!r} != 'PASS'")
        if entry.get("git_sha") != manifest_sha:
            errors.append(f"[{suite_name}] Manifest entry git_sha={entry.get('git_sha')!r} != {manifest_sha!r}")

        resolved = is_safe_relative_path(bundle_root, rel_file)
        if resolved is None:
            errors.append(f"[{suite_name}] Unsafe or traversal suite path: {rel_file!r}")
            continue
        if not resolved.is_file():
            errors.append(f"[{suite_name}] Referenced suite file missing: {rel_file}")
            continue
        referenced_suite_paths.add(resolved.resolve())

        disk_sha = sha256_file(resolved)
        if disk_sha != recorded_sha:
            errors.append(
                f"[{suite_name}] Tampered suite file digest: recorded={recorded_sha} disk={disk_sha}"
            )
            continue

        try:
            suite_data = json.loads(resolved.read_text(encoding="utf-8"))
        except Exception as exc:
            errors.append(f"[{suite_name}] Failed parsing suite JSON: {exc}")
            continue

        if not isinstance(suite_data, dict):
            errors.append(f"[{suite_name}] Suite JSON root must be an object")
            continue

        seen_suites[suite_name] = suite_data

        # Envelope checks
        if suite_data.get("schema_version") != SCHEMA_VERSION:
            errors.append(f"[{suite_name}] Invalid suite schema_version: {suite_data.get('schema_version')!r}")
        if suite_data.get("suite") != suite_name:
            errors.append(f"[{suite_name}] Suite internal name mismatch: {suite_data.get('suite')!r}")
        if suite_data.get("status") != "PASS":
            errors.append(f"[{suite_name}] Suite status={suite_data.get('status')!r} != 'PASS'")
        if suite_data.get("git_sha") != manifest_sha:
            errors.append(
                f"[{suite_name}] Suite git_sha={suite_data.get('git_sha')!r} != manifest git_sha={manifest_sha!r}"
            )
        if not ISO_UTC_RE.match(str(suite_data.get("generated_at_utc", ""))):
            errors.append(f"[{suite_name}] Invalid generated_at_utc")
        if float(suite_data.get("duration_ms", -1)) < 0:
            errors.append(f"[{suite_name}] Negative duration_ms")
        if suite_data.get("errors"):
            errors.append(f"[{suite_name}] Non-empty errors list: {suite_data.get('errors')}")

        checks = suite_data.get("checks", [])
        if not isinstance(checks, list) or len(checks) == 0:
            errors.append(f"[{suite_name}] Suite must contain >= 1 check")
        else:
            for chk in checks:
                if not isinstance(chk, dict) or chk.get("status") != "PASS":
                    errors.append(f"[{suite_name}] Check failed: {chk}")
            if int(entry.get("checks_total", -1)) != len(checks) or int(entry.get("checks_passed", -1)) != len(checks):
                errors.append(
                    f"[{suite_name}] Manifest check counts ({entry.get('checks_passed')}/{entry.get('checks_total')}) "
                    f"do not match suite checks ({len(checks)})"
                )

        # Validate artifacts metadata & verify on-disk digest whenever artifact sits inside bundle_root
        artifacts = suite_data.get("artifacts", [])
        if not isinstance(artifacts, list):
            errors.append(f"[{suite_name}] artifacts must be a list")
        else:
            for art in artifacts:
                if not isinstance(art, dict):
                    errors.append(f"[{suite_name}] non-object artifact record")
                    continue
                a_name = str(art.get("name", ""))
                a_path = str(art.get("path", ""))
                a_sha = str(art.get("sha256", ""))
                a_size = int(art.get("size_bytes", 0))
                if not a_name or not a_path or not SHA256_RE.match(a_sha) or a_size <= 0:
                    errors.append(f"[{suite_name}] invalid artifact record: {art}")
                    continue
                base_name = Path(a_name).name
                for cand_rel in (a_path, f"extras/{base_name}", f"sbom/{base_name}"):
                    local_art = is_safe_relative_path(bundle_root, cand_rel)
                    if local_art is not None and local_art.is_file():
                        if sha256_file(local_art) != a_sha:
                            errors.append(f"[{suite_name}] Tampered artifact on disk: {cand_rel}")

        verify_suite_domain_invariants(suite_name, suite_data, mode, errors)

    # In main/release modes, when extras/ companion directory exists, cross-verify exact companion SHA-256 digests
    extras_dir = bundle_root / "extras"
    if mode in ("main", "release") and extras_dir.is_dir():
        companion_checks = [
            ("formal-proofs", "evidence.json", lambda m: str(m.get("formal_evidence_sha256", ""))),
            ("security", "cobordum-cyclonedx.json", lambda m: str(m.get("sbom_sha256", ""))),
            ("container", "trivy-container.json", lambda m: str((m.get("trivy") or {}).get("report_sha256", ""))),
        ]
        for s_name, fname, getter in companion_checks:
            fpath = extras_dir / fname
            if fpath.is_file() and s_name in seen_suites:
                expected_sha = getter(seen_suites[s_name].get("metrics", {}) or {})
                disk_sha = sha256_file(fpath)
                if not expected_sha or disk_sha != expected_sha:
                    errors.append(
                        f"[{s_name}] Companion artifact extras/{fname} digest mismatch "
                        f"(disk={disk_sha} expected={expected_sha})"
                    )

    # Reject untracked *.json files sitting in bundle_root/suites/
    suites_dir = bundle_root / "suites"
    if suites_dir.is_dir():
        for on_disk in sorted(suites_dir.glob("*.json")):
            if on_disk.resolve() not in referenced_suite_paths:
                errors.append(f"Untracked suite file in suites/ not listed in manifest: {on_disk.name}")

    # Required suite presence check
    for req in REQUIRED_SUITES_BY_MODE.get(mode, []):
        if req not in seen_suites:
            errors.append(f"Missing required suite for mode={mode}: {req}")

    # Binary target presence check
    binary_suites = [s for s in seen_suites if s.startswith("binary-")]
    if expected_binary_targets:
        for target in expected_binary_targets:
            key = f"binary-{target}"
            if key not in seen_suites:
                errors.append(f"Missing required binary smoke suite: {key}")
    elif not binary_suites:
        errors.append(f"Mode={mode} requires at least one binary-<target> smoke suite")

    # In main/release mode, if container summary skipped runtime, require BOTH native per-arch runtime suites
    if mode in ("main", "release") and "container" in seen_suites:
        c_metrics = seen_suites["container"].get("metrics", {}) or {}
        if c_metrics.get("non_root_uid", -1) == -1:
            for arch_suite in ("container-amd64", "container-arm64"):
                if arch_suite not in seen_suites:
                    errors.append(
                        f"Missing per-arch runtime container suite {arch_suite} (required when container summary skipped runtime)"
                    )

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Fail-closed verifier for Cobordum CI/CD evidence bundles")
    parser.add_argument("--manifest", required=True, help="Path to evidence-manifest.json")
    parser.add_argument("--mode", required=True, choices=("local", "pr", "main", "release"))
    parser.add_argument("--expected-git-sha", default=None)
    parser.add_argument(
        "--expected-binary-targets",
        default="",
        help="Comma-separated list of required binary target triples",
    )
    args = parser.parse_args()

    targets = [t.strip() for t in args.expected_binary_targets.split(",") if t.strip()]
    errors = verify_bundle(
        Path(args.manifest),
        mode=args.mode,
        expected_git_sha=args.expected_git_sha,
        expected_binary_targets=targets,
    )
    if errors:
        print(f"EVIDENCE VERIFICATION FAILED ({len(errors)} violation(s)):", file=sys.stderr)
        for idx, err in enumerate(errors, start=1):
            print(f"  {idx}. {err}", file=sys.stderr)
        return 1

    print(f"EVIDENCE VERIFICATION PASSED (mode={args.mode}, manifest={args.manifest})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
