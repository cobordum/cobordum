#!/usr/bin/env python3
"""Fail-closed verifier for Cobordum CI/CD evidence bundles (schema v1.0.0)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent))
import postgres_pools  # noqa: E402
import review_evidence  # noqa: E402
from evidence_lib import (  # noqa: E402
    CONTAINER_PLATFORMS,
    EXPECTED_EXAMPLES,
    EXPECTED_WORKSPACE_CRATES,
    GIT_SHA_RE,
    ISO_UTC_RE,
    SCHEMA_VERSION,
    SHA256_RE,
    UNEXECUTED_TARGETS,
    compute_manifest_fingerprint,
    container_spdx_name,
    container_spdx_sha256,
    counter,
    is_safe_relative_path,
    read_json,
    sha256_file,
)

# A summary can exercise only one native runtime. Every release needs both.
CD_SUITES = [
    "rust-quality", "formal-proofs", "infra-contracts", "postgres-integration",
    "security", "container", "container-amd64", "container-arm64",
]
REQUIRED_SUITES_BY_MODE: Dict[str, List[str]] = {
    "local": ["rust-quality", "formal-proofs", "infra-contracts"],
    "pr": ["rust-quality", "formal-proofs", "infra-contracts", "postgres-integration", "security", "container"],
    "main": CD_SUITES,
    "release": CD_SUITES,
}

BINARY_CHECKS = [
    "binary_digests", "cli_version_help", "validate_examples", "sqlite_migrate",
    "ephemeral_serve_smoke", "audit_verify_sqlite", "daemon_install_status_uninstall",
]
UNEXECUTED_BINARY_CHECKS = ["binary_digests", "macos_arm64_static"]
RUNTIME_CHECKS = [
    "image_metadata_and_oci_labels", "distroless_no_shell", "container_binaries_version",
    "container_validate_manifest_ro", "container_postgres_e2e_and_nonroot",
]
NATIVE_CONTAINER_CHECKS = RUNTIME_CHECKS + ["trivy_scan", "published_runtime_matches_local"]
REQUIRED_CHECK_IDS: Dict[str, List[str]] = {
    "container-amd64": NATIVE_CONTAINER_CHECKS,
    "container-arm64": NATIVE_CONTAINER_CHECKS,
    "rust-quality": [
        "rustfmt",
        "clippy",
        "hexagonal_domain_purity",
        "unsafe_code_forbid",
        "cargo_test_compile_all",
        "cargo_test_workspace",
    ],
    "formal-proofs": ["z3_run_proofs", "review_models_and_compiled_rust", "formal_evidence_integrity"],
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


def not_run(suite: str, metrics: Dict[str, Any]) -> bool:
    """Only targets that their build machine cannot run may skip the smoke test, and only by saying so."""
    return suite.removeprefix("binary-") in UNEXECUTED_TARGETS and metrics.get("executed") is False


def required_checks(suite: str, mode: str, metrics: Dict[str, Any]) -> List[str]:
    """The CD index delegates runtime checks to the two native suites."""
    cd = mode in ("main", "release")
    checks = list(REQUIRED_CHECK_IDS.get(suite, []))
    if suite.startswith("binary-"):
        checks.extend(UNEXECUTED_BINARY_CHECKS if not_run(suite, metrics) else BINARY_CHECKS)
        if suite.endswith("-musl"):
            checks.append("static_musl_linkage")
        if cd or metrics.get("archive_sha256"):
            checks.append("archive_extract")
    elif suite == "container":
        if mode == "pr" or metrics.get("non_root_uid", -1) != -1:
            checks.extend(RUNTIME_CHECKS)
        if mode != "local" or metrics.get("trivy") is not None:
            checks.append("trivy_scan")
        if cd or (metrics.get("ghcr") or {}).get("pushed") is True:
            checks.extend(["ghcr_multiarch_publish", "container_spdx"])
    elif suite == "postgres-integration" and (mode != "local" or "pool_tests" in metrics):
        checks.append("postgres_pool_tests")
    return checks


def verify_test_counts(tests: Dict[str, Any], errors: List[str]) -> None:
    """Reconcile each Cargo target, crate and workspace total without rounding."""
    if counter(tests, "total_passed") <= 0:
        errors.append("[rust-quality] tests.total_passed must be > 0")
    if counter(tests, "total_failed") != 0:
        errors.append(f"[rust-quality] tests.total_failed must be 0, got {tests.get('total_failed')}")
    by_crate = tests.get("by_crate")
    if not isinstance(by_crate, dict) or set(by_crate) != set(EXPECTED_WORKSPACE_CRATES):
        errors.append("[rust-quality] tests.by_crate must contain each workspace crate")
        return
    totals = dict.fromkeys(("passed", "failed", "ignored", "filtered_out"), 0)
    target_count = 0
    for crate, row in by_crate.items():
        if not isinstance(row, dict) or counter(row, "exit_code") != 0 or counter(row, "failed") != 0:
            errors.append(f"[rust-quality] missing or unsuccessful test result for {crate}")
            continue
        targets = row.get("targets")
        if not isinstance(targets, list) or not targets or any(
            not isinstance(t, dict) or t.get("outcome") != "ok"
            or not isinstance(t.get("name"), str) or t["name"].strip() in ("", "default")
            for t in targets
        ):
            errors.append(f"[rust-quality] missing or unsuccessful test targets for {crate}")
            continue
        target_count += len(targets)
        for key in totals:
            values = [counter(t, key) for t in targets]
            if min(values) < 0 or sum(values) != counter(row, key):
                errors.append(f"[rust-quality] invalid or inconsistent {key} count for {crate}")
            totals[key] += sum(values)
    for key, value in {**totals, "targets": target_count}.items():
        if value != counter(tests, "total_" + key):
            errors.append(f"[rust-quality] tests.total_{key} disagrees with Cargo test targets")


def verify_trivy_dict(suite_name: str, trivy: Any, errors: List[str], *, required: bool) -> None:
    if not isinstance(trivy, dict):
        if required:
            errors.append(f"[{suite_name}] missing required Trivy scan metrics")
        return
    if counter(trivy, "critical") != 0:
        errors.append(f"[{suite_name}] Trivy critical vulnerabilities={trivy.get('critical')} must be 0")
    if counter(trivy, "high") != 0:
        errors.append(f"[{suite_name}] Trivy high vulnerabilities={trivy.get('high')} must be 0")
    if counter(trivy, "secrets") != 0:
        errors.append(f"[{suite_name}] Trivy secrets={trivy.get('secrets')} must be 0")
    if not SHA256_RE.match(str(trivy.get("report_sha256", ""))):
        errors.append(f"[{suite_name}] invalid trivy.report_sha256")


def verify_container_runtime_invariants(suite_name: str, metrics: Dict[str, Any], errors: List[str]) -> None:
    expected_platform = "linux/arm64" if suite_name == "container-arm64" else "linux/amd64"
    if metrics.get("runtime_platform") != expected_platform:
        errors.append(f"[{suite_name}] Runtime image must be {expected_platform}")
    if counter(metrics, "non_root_uid") != 65532:
        errors.append(f"[{suite_name}] non_root_uid must be 65532, got {metrics.get('non_root_uid')}")
    if metrics.get("config_user") != "65532:65532":
        errors.append(f"[{suite_name}] config_user must be 65532:65532, got {metrics.get('config_user')!r}")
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

    checks = data.get("checks") or []
    check_ids = {c["id"] for c in checks if isinstance(c, dict) and isinstance(c.get("id"), str) and c["id"].strip()}
    if len(check_ids) != len(checks):
        errors.append(f"[{suite_name}] check IDs must be unique nonempty strings")
    for req_chk in required_checks(suite_name, mode, metrics):
        if req_chk not in check_ids:
            errors.append(f"[{suite_name}] missing required check id: {req_chk}")

    if suite_name == "rust-quality":
        tests = metrics.get("tests", {}) or {}
        if counter(metrics, "unsafe_occurrences_found") != 0:
            errors.append(f"[rust-quality] unsafe_occurrences_found must be 0, got {metrics.get('unsafe_occurrences_found')}")
        if counter(metrics, "unsafe_code_forbid_crates") < len(EXPECTED_WORKSPACE_CRATES):
            errors.append(f"[rust-quality] unsafe_code_forbid_crates < {len(EXPECTED_WORKSPACE_CRATES)}")
        verify_test_counts(tests, errors)

    elif suite_name == "formal-proofs":
        for check in data.get("checks") or []:
            if not isinstance(check, dict) or check.get("id") not in ("z3_run_proofs", "review_models_and_compiled_rust"):
                continue
            details = check.get("details")
            if not isinstance(details, dict) or counter(details, "exit_code") != 0:
                errors.append(f"[formal-proofs] {check['id']} needs a successful exit")
        errors.extend(f"[formal-proofs] {msg}" for msg in review_evidence.problems(metrics.get("review")))
        proof_files = counter(metrics, "proof_files")
        total_theorems = counter(metrics, "total_theorems")
        unsat_count = counter(metrics, "unsat_count")
        sat_count = counter(metrics, "sat_count")
        unknown_count = counter(metrics, "unknown_count")
        error_count = counter(metrics, "error_count")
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
        if not isinstance(proof_digests, dict):
            errors.append("[formal-proofs] proof_digests must be a JSON object")
            return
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
                or counter(info, "expected_check_sats") <= 0
                or counter(info, "unsat_count") != counter(info, "expected_check_sats")
            ):
                errors.append(f"[formal-proofs] invalid proof_digest entry for {fname}")
            else:
                digest_unsat_sum += counter(info, "unsat_count")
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
            if counter(ov, "nginx_matches") != 0:
                errors.append(f"[infra-contracts] overlay {req_ov} has nginx_matches={ov.get('nginx_matches')}")
            if ov.get("hardened_security_context") is not True:
                errors.append(f"[infra-contracts] overlay {req_ov} missing hardened_security_context=true")
            if ov.get("routing_exposes_metrics") is not False:
                errors.append(f"[infra-contracts] overlay {req_ov} exposes metrics via routing")
        gw = overlays.get("gateway-api", {}) or {}
        if counter(gw, "ingress_count") != 0 or counter(gw, "httproute_count") < 1:
            errors.append("[infra-contracts] gateway-api contract violated (ingress!=0 or httproute<1)")
        prod = overlays.get("production", {}) or {}
        if prod.get("dual_sandbox") is not True or prod.get("direct_worker_removed") is not True:
            errors.append("[infra-contracts] production dual-sandbox contract violated")

        oa = metrics.get("openapi", {}) or {}
        if counter(oa, "path_count") < 50 or counter(oa, "operation_count") < 150:
            errors.append("[infra-contracts] OpenAPI route counts below threshold")
        if counter(oa, "duplicate_paths") != 0 or counter(oa, "unresolved_refs") != 0:
            errors.append("[infra-contracts] OpenAPI has duplicate paths or unresolved $refs")

        examples = metrics.get("examples_validated", []) or []
        if not isinstance(examples, list):
            errors.append("[infra-contracts] examples_validated must be a list")
            examples = []
        verified = set()
        for example in examples:
            if not isinstance(example, dict) or not isinstance(example.get("file"), str):
                errors.append("[infra-contracts] invalid example record")
                continue
            path = example["file"]
            if path in verified:
                errors.append(f"[infra-contracts] duplicate example {path}")
            if (path not in EXPECTED_EXAMPLES or example.get("kind") != EXPECTED_EXAMPLES[path]
                    or example.get("valid") is not True
                    or not SHA256_RE.fullmatch(str(example.get("hash", "")))):
                errors.append(f"[infra-contracts] invalid manifest evidence for {path}")
                continue
            verified.add(path)
        for missing in sorted(EXPECTED_EXAMPLES.keys() - verified):
            errors.append(f"[infra-contracts] examples_validated missing valid {missing}")

    elif suite_name == "postgres-integration":
        if mode != "local" or "pool_tests" in metrics or "postgres_pool_tests" in check_ids:
            errors.extend(f"[{suite_name}] {msg}" for msg in postgres_pools.problems(metrics.get("pool_tests")))
        if counter(metrics, "healthz_status") != 200:
            errors.append(f"[postgres-integration] healthz_status={metrics.get('healthz_status')} != 200")
        if metrics.get("readyz_pqc_signer") != "Ed25519+ML-DSA-65":
            errors.append(f"[postgres-integration] readyz_pqc_signer={metrics.get('readyz_pqc_signer')!r} invalid")
        if counter(metrics, "openapi_bytes") <= 0 or counter(metrics, "internal_metrics_lines") <= 0:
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
        if counter(metrics, "cobordum_size_bytes") <= 0 or counter(metrics, "daemon_size_bytes") <= 0:
            errors.append(f"[{suite_name}] binary size_bytes must be > 0")
        if expected_target.endswith("-musl") and metrics.get("static_musl_verified") is not True:
            errors.append(f"[{suite_name}] static_musl_verified must be true for musl target")
        if mode in ("main", "release"):
            if not SHA256_RE.match(str(metrics.get("archive_sha256", ""))) or counter(metrics, "archive_size_bytes") <= 0:
                errors.append(f"[{suite_name}] archive_sha256 and archive_size_bytes required in {mode} mode")
        if not_run(suite_name, metrics):
            return
        if not str(metrics.get("cobordum_version", "")).startswith("cobordum "):
            errors.append(f"[{suite_name}] missing cobordum_version")
        if not str(metrics.get("daemon_version", "")).startswith("cobordum-daemon "):
            errors.append(f"[{suite_name}] missing daemon_version")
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
        if counter(metrics, "vulnerabilities_found") != 0:
            errors.append(f"[security] vulnerabilities_found={metrics.get('vulnerabilities_found')} must be 0")
        if metrics.get("cargo_deny_passed") is not True:
            errors.append("[security] cargo_deny_passed must be true")
        if counter(metrics, "sbom_component_count") <= 0:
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
    if not manifest_path.is_file():
        return [f"Evidence manifest not found: {manifest_path}"]

    try:
        manifest = read_json(manifest_path)
    except Exception as exc:
        return [f"Failed parsing evidence manifest JSON: {exc}"]
    return verify_manifest(
        manifest, manifest_path.parent, mode=mode, expected_git_sha=expected_git_sha,
        expected_binary_targets=expected_binary_targets,
    )


def verify_manifest(
    manifest: Dict[str, Any],
    bundle_root: Path,
    *,
    mode: str,
    expected_git_sha: Optional[str] = None,
    expected_binary_targets: Sequence[str] = (),
) -> List[str]:
    """Apply the same checks before reporting a verdict and when replaying a bundle."""
    errors: List[str] = []
    if not isinstance(manifest, dict):
        return ["Evidence manifest root must be a JSON object"]

    if manifest.get("schema_version") != SCHEMA_VERSION:
        errors.append(f"Unsupported schema_version: {manifest.get('schema_version')!r}")
    if manifest.get("mode") != mode:
        errors.append(f"Manifest mode={manifest.get('mode')!r} != required mode={mode!r}")
    if "local_checkout" in manifest and (
        mode != "local" or manifest["local_checkout"] not in ("clean", "modified", "unknown")
    ):
        errors.append("Invalid local checkout state")
    if manifest.get("verdict") != "PASS":
        errors.append(f"Manifest verdict={manifest.get('verdict')!r} != 'PASS'")

    manifest_sha = str(manifest.get("git_sha", ""))
    if not GIT_SHA_RE.match(manifest_sha):
        errors.append(f"Invalid manifest git_sha: {manifest_sha!r}")
    if mode in ("pr", "main", "release") and manifest_sha == "0" * 40:
        errors.append(f"Zero placeholder git_sha forbidden in {mode} mode")
    if expected_git_sha and manifest_sha != expected_git_sha:
        errors.append(f"Manifest git_sha={manifest_sha} != expected_git_sha={expected_git_sha}")
    for field in ("git_ref", "workflow_run_id"):
        if not isinstance(manifest.get(field), str) or not manifest[field].strip():
            errors.append(f"Missing manifest {field}")

    if not ISO_UTC_RE.match(str(manifest.get("generated_at_utc", ""))):
        errors.append(f"Invalid manifest generated_at_utc: {manifest.get('generated_at_utc')!r}")

    suites_list = manifest.get("suites")
    if not isinstance(suites_list, list) or not suites_list:
        return errors + ["Manifest contains no suites"]
    if not all(isinstance(s, dict) for s in suites_list):
        return errors + ["Non-object suite entry in manifest"]

    expected_fp = compute_manifest_fingerprint(manifest)
    if manifest.get("manifest_fingerprint_sha256") != expected_fp:
        errors.append(
            f"Manifest fingerprint mismatch: recorded={manifest.get('manifest_fingerprint_sha256')} "
            f"computed={expected_fp}"
        )

    if counter(manifest, "suite_count") != len(suites_list):
        errors.append(f"Manifest suite_count={manifest.get('suite_count')} != len(suites)={len(suites_list)}")

    seen_suites: Dict[str, Dict[str, Any]] = {}
    referenced_suite_paths: set[Path] = set()

    for entry in suites_list:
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
        if counter(entry, "size_bytes") != resolved.stat().st_size:
            errors.append(f"[{suite_name}] Incorrect suite size_bytes")

        try:
            suite_data = read_json(resolved)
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
        for field in ("git_ref", "workflow_run_id"):
            if suite_data.get(field) != manifest.get(field):
                errors.append(f"[{suite_name}] Suite {field} does not match manifest {field}")
        if not ISO_UTC_RE.match(str(suite_data.get("generated_at_utc", ""))):
            errors.append(f"[{suite_name}] Invalid generated_at_utc")
        duration = suite_data.get("duration_ms")
        if type(duration) not in (int, float) or not 0 <= duration < float("inf") or duration != entry.get("duration_ms"):
            errors.append(f"[{suite_name}] Invalid or inconsistent duration_ms")
        if suite_data.get("errors"):
            errors.append(f"[{suite_name}] Non-empty errors list: {suite_data.get('errors')}")

        checks = suite_data.get("checks", [])
        if not isinstance(checks, list) or len(checks) == 0:
            errors.append(f"[{suite_name}] Suite must contain >= 1 check")
        else:
            for chk in checks:
                if not isinstance(chk, dict) or chk.get("status") != "PASS":
                    errors.append(f"[{suite_name}] Check failed: {chk}")
            if counter(entry, "checks_total") != len(checks) or counter(entry, "checks_passed") != len(checks):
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
                a_size = art.get("size_bytes", 0)
                if not a_name or not a_path or not SHA256_RE.match(a_sha) or type(a_size) is not int or a_size <= 0:
                    errors.append(f"[{suite_name}] invalid artifact record: {art}")
                    continue
                base_name = Path(a_name).name
                for cand_rel in (a_path, f"extras/{base_name}", f"sbom/{base_name}"):
                    local_art = is_safe_relative_path(bundle_root, cand_rel)
                    if local_art is not None and local_art.is_file():
                        if local_art.stat().st_size != a_size or sha256_file(local_art) != a_sha:
                            errors.append(f"[{suite_name}] Tampered artifact on disk: {cand_rel}")

        try:
            verify_suite_domain_invariants(suite_name, suite_data, mode, errors)
        except (AttributeError, TypeError, ValueError, OverflowError) as exc:
            errors.append(f"[{suite_name}] Invalid domain metrics: {exc}")

    # The offline check enforces the same companion inventory as the CD job.
    if mode in ("main", "release"):
        # Connect the artifact tested on each native runner to the exact
        # repository and child digest observed after merging the OCI index.
        for platform in CONTAINER_PLATFORMS:
            name = "container-" + platform.split("/")[1]
            if name not in seen_suites or "container" not in seen_suites:
                continue  # Required suites are checked below.
            try:
                native = seen_suites[name]["metrics"]
                ghcr = seen_suites["container"]["metrics"]["ghcr"]
                ref = f"{ghcr['image']}@{ghcr['platform_digests'][platform]}"
                if (native["runtime_manifest"] != ref or not SHA256_RE.fullmatch(native["runtime_sha256"])
                        or native["published_runtime_sha256"] != native["runtime_sha256"]):
                    errors.append(f"[{name}] Published runtime differs from tested image")
            except (TypeError, KeyError) as exc:
                errors.append(f"[{name}] Missing or invalid runtime evidence: {exc}")

        for suite, filename, metric in (
            ("formal-proofs", "evidence.json", "formal_evidence_sha256"),
            ("security", "cobordum-cyclonedx.json", "sbom_sha256"),
            ("container", "trivy-container.json", "report_sha256"),
            *(("container", container_spdx_name(platform), platform) for platform in CONTAINER_PLATFORMS),
        ):
            rel = f"extras/{filename}"
            path = is_safe_relative_path(bundle_root, rel)
            if path is None or not path.is_file():
                errors.append(f"[{suite}] Missing required companion {rel}")
                continue
            if suite not in seen_suites:
                continue  # Required suites are checked below.
            try:
                metrics = seen_suites[suite]["metrics"]
                if metric in CONTAINER_PLATFORMS:
                    observed = container_spdx_sha256(path, metrics, metric)
                    expected = metrics["spdx"][metric]["sha256"]
                else:
                    observed = sha256_file(path)
                    expected = metrics["trivy"][metric] if metric == "report_sha256" else metrics[metric]
                if observed != expected:
                    errors.append(f"[{suite}] Companion artifact {rel} digest mismatch")
            except (OSError, ValueError, TypeError, AttributeError, KeyError) as exc:
                errors.append(f"[{suite}] Invalid companion {rel}: {exc}")

    # Reject untracked *.json files sitting in bundle_root/suites/
    suites_dir = bundle_root / "suites"
    if suites_dir.is_dir():
        for on_disk in sorted(suites_dir.rglob("*.json")):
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
