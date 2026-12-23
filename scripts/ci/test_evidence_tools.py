#!/usr/bin/env python3
"""Self-test suite proving Cobordum's fail-closed evidence verifier, packager, and security linters."""

from __future__ import annotations

import json
import os
import struct
import sys
import tarfile
import tempfile
import unittest
import zipfile
from argparse import Namespace
from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_workflows  # noqa: E402
import collect_binary_smoke  # noqa: E402
import collect_container_evidence  # noqa: E402
import collect_evidence  # noqa: E402
import collect_infra_contracts  # noqa: E402
import container_runtime  # noqa: E402
import evidence_lib  # noqa: E402
import package_release  # noqa: E402
import postgres_pools  # noqa: E402
import promote_tags  # noqa: E402
import render_evidence_summary  # noqa: E402
import review_evidence  # noqa: E402
import verify_evidence  # noqa: E402

SAMPLE_SHA = "a" * 40
SAMPLE_DIGEST = "b" * 64
IMAGE = "ghcr.io/cobordum/cobordum"
PLATFORM_DIGESTS = {"linux/amd64": "sha256:" + "1" * 64, "linux/arm64": "sha256:" + "2" * 64}


def spdx_fixture(checksum: str = "1" * 64) -> Dict[str, Any]:
    return {
        "spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "name": IMAGE,
        "documentNamespace": "https://example.invalid/sbom",
        "packages": [{
            "SPDXID": "SPDXRef-DocumentRoot-Image-test", "name": IMAGE, "primaryPackagePurpose": "CONTAINER",
            "checksums": [{"algorithm": "SHA256", "checksumValue": checksum}],
        }],
    }


def sample_checks_for(suite: str, metrics: Dict[str, Any], status: str = "PASS") -> List[Dict[str, Any]]:
    if suite.startswith("binary-"):
        req_ids = [
            "binary_digests", "cli_version_help", "validate_examples", "sqlite_migrate",
            "ephemeral_serve_smoke", "audit_verify_sqlite", "daemon_install_status_uninstall",
        ]
        if suite.endswith("-musl"):
            req_ids.append("static_musl_linkage")
        if metrics.get("archive_sha256"):
            req_ids.append("archive_extract")
    elif suite == "container":
        req_ids = []
        if metrics.get("non_root_uid") != -1:
            req_ids.extend(["image_metadata_and_oci_labels", "distroless_no_shell", "container_binaries_version",
                            "container_validate_manifest_ro", "container_postgres_e2e_and_nonroot"])
        if metrics.get("trivy"):
            req_ids.append("trivy_scan")
        if metrics.get("ghcr", {}).get("pushed"):
            req_ids.extend(["ghcr_multiarch_publish", "container_spdx"])
    elif suite == "postgres-integration" and "pool_tests" in metrics:
        req_ids = [*verify_evidence.REQUIRED_CHECK_IDS[suite], "postgres_pool_tests"]
    else:
        req_ids = verify_evidence.REQUIRED_CHECK_IDS[suite]
    return [{"id": cid, "status": status, "duration_ms": 10.0,
             "details": {"exit_code": 0} if cid in ("review_models_and_compiled_rust", "z3_run_proofs") else {}}
            for cid in req_ids]


def make_suite(suite: str, metrics: Dict[str, Any], *, status: str = "PASS", git_sha: str = SAMPLE_SHA) -> Dict[str, Any]:
    return {
        "schema_version": evidence_lib.SCHEMA_VERSION,
        "suite": suite,
        "status": status,
        "git_sha": git_sha,
        "git_ref": "refs/heads/main",
        "workflow_run_id": "999",
        "generated_at_utc": "2026-12-21T10:30:00Z",
        "duration_ms": 123.4,
        "runner": {"os": "linux", "arch": "x86_64", "hostname": "ci", "python_version": "3.12.0"},
        "checks": sample_checks_for(suite, metrics, status=status),
        "metrics": metrics,
        "artifacts": [],
        "errors": [] if status == "PASS" else ["forced failure"],
    }


def sample_metrics(suite: str, *, pushed: bool = False, mode: str = "pr") -> Dict[str, Any]:
    if suite == "rust-quality":
        return {
            "unsafe_code_forbid_crates": len(evidence_lib.EXPECTED_WORKSPACE_CRATES),
            "unsafe_occurrences_found": 0,
            "tests": {
                "total_passed": 10 * len(evidence_lib.EXPECTED_WORKSPACE_CRATES),
                "total_targets": len(evidence_lib.EXPECTED_WORKSPACE_CRATES),
                "total_failed": 0, "total_ignored": 0, "total_filtered_out": 0,
                "by_crate": {
                    c: {"exit_code": 0, "passed": 10, "failed": 0, "ignored": 0, "filtered_out": 0,
                        "targets": [{"name": "src/lib.rs", "outcome": "ok", "passed": 10, "failed": 0,
                                     "ignored": 0, "filtered_out": 0}]}
                    for c in evidence_lib.EXPECTED_WORKSPACE_CRATES
                },
            },
        }
    if suite == "formal-proofs":
        proof_counts = {
            "proof_01_state_machine.smt2": 8,
            "proof_02_dual_sandbox.smt2": 6,
            "proof_03_rbac_tenancy.smt2": 6,
            "proof_04_permissions.smt2": 6,
            "proof_05_audit_chain.smt2": 5,
            "proof_06_compaction.smt2": 5,
            "proof_07_guardrails_learning.smt2": 7,
            "proof_08_swarm_multiagent.smt2": 12,
            "proof_09_open_factory.smt2": 12,
        }
        return {
            "review": review_evidence.expected(),
            "proof_files": len(proof_counts),
            "total_theorems": sum(proof_counts.values()),
            "unsat_count": sum(proof_counts.values()),
            "sat_count": 0,
            "unknown_count": 0,
            "error_count": 0,
            "formal_evidence_sha256": SAMPLE_DIGEST,
            "proof_digests": {
                fname: {"sha256": SAMPLE_DIGEST, "expected_check_sats": cnt, "unsat_count": cnt, "status": "PASS"}
                for fname, cnt in proof_counts.items()
            },
        }
    if suite == "infra-contracts":
        return {
            "kustomize_overlays": {
                "base": {"nginx_matches": 0, "hardened_security_context": True, "routing_exposes_metrics": False},
                "local-kind": {"nginx_matches": 0, "hardened_security_context": True, "routing_exposes_metrics": False},
                "production": {
                    "nginx_matches": 0,
                    "hardened_security_context": True,
                    "routing_exposes_metrics": False,
                    "dual_sandbox": True,
                    "direct_worker_removed": True,
                },
                "gateway-api": {
                    "nginx_matches": 0,
                    "hardened_security_context": True,
                    "routing_exposes_metrics": False,
                    "ingress_count": 0,
                    "httproute_count": 1,
                },
            },
            "openapi": {"openapi_version": "3.1.2", "path_count": 120, "operation_count": 211, "duplicate_paths": 0, "unresolved_refs": 0},
            "examples_validated": [
                {"file": "examples/agent-assistant.yaml", "kind": "agent", "valid": True, "hash": SAMPLE_DIGEST},
                {"file": "examples/agent-multi-instance-triage.yaml", "kind": "agent", "valid": True, "hash": SAMPLE_DIGEST},
                {"file": "examples/agent-factory-worker.yaml", "kind": "agent", "valid": True, "hash": SAMPLE_DIGEST},
                {"file": "examples/swarm-research-review.yaml", "kind": "swarm", "valid": True, "hash": SAMPLE_DIGEST},
                {"file": "examples/swarm-software-factory.yaml", "kind": "swarm", "valid": True, "hash": SAMPLE_DIGEST},
                {"file": "examples/swarm-modular-factory.yaml", "kind": "swarm", "valid": True, "hash": SAMPLE_DIGEST},
                {"file": "examples/eval-compliance.yaml", "kind": "eval", "valid": True, "hash": SAMPLE_DIGEST},
                {"file": "examples/eval-software-factory.yaml", "kind": "eval", "valid": True, "hash": SAMPLE_DIGEST},
                {"file": "examples/open-factory", "kind": "factory", "valid": True, "hash": SAMPLE_DIGEST},
            ],
        }
    if suite == "postgres-integration":
        return {
            "pool_tests": {"exit_code": 0, "passed": sorted(postgres_pools.REQUIRED)},
            "healthz_status": 200,
            "readyz_pqc_signer": "Ed25519+ML-DSA-65",
            "openapi_bytes": 42000,
            "internal_metrics_lines": 50,
            "public_metrics_isolated_404": True,
            "audit_verify_fail_closed_rejected": True,
            "audit_verify_valid": True,
        }
    if suite.startswith("binary-"):
        target = suite.removeprefix("binary-")
        return {
            "target": target,
            "cobordum_sha256": SAMPLE_DIGEST,
            "cobordum_size_bytes": 12345678,
            "cobordum_version": "cobordum 0.1.0",
            "daemon_sha256": SAMPLE_DIGEST,
            "daemon_size_bytes": 9876543,
            "daemon_version": "cobordum-daemon 0.1.0",
            "archive_sha256": SAMPLE_DIGEST if mode in ("main", "release") else "",
            "archive_size_bytes": 15000000 if mode in ("main", "release") else 0,
            "static_musl_verified": True if target.endswith("-musl") else None,
            "http_checks_passed": True,
            "public_metrics_isolated_404": True,
            "audit_verify_valid": True,
            "daemon_lifecycle_verified": True,
        }
    if suite == "container" or suite.startswith("container-"):
        platform = "linux/arm64" if suite == "container-arm64" else "linux/amd64"
        return {
            "image": f"{IMAGE}@sha256:{SAMPLE_DIGEST}",
            "config_user": "65532:65532",
            "runtime_platform": platform,
            "runtime_sha256": SAMPLE_DIGEST,
            "published_runtime_sha256": SAMPLE_DIGEST,
            "runtime_manifest": f"{IMAGE}@{PLATFORM_DIGESTS[platform]}",
            "spdx": {
                name: {"sha256": SAMPLE_DIGEST, "subject_digest": digest} for name, digest in PLATFORM_DIGESTS.items()
            },
            "non_root_uid": -1 if suite == "container" and pushed else 65532,
            "distroless_no_shell": True,
            "public_metrics_isolated_404": True,
            "audit_verify_fail_closed_rejected": True,
            "audit_verify_valid": True,
            "graceful_sigterm_exit_zero": True,
            "trivy": {"critical": 0, "high": 0, "medium": 0, "low": 0, "secrets": 0, "report_sha256": SAMPLE_DIGEST},
            "ghcr": {
                "pushed": pushed if suite == "container" else False,
                "image": IMAGE,
                "platform_digests": PLATFORM_DIGESTS,
                "digest": f"sha256:{SAMPLE_DIGEST}" if (pushed and suite == "container") else "",
                "tags": ["main", "edge"] if (pushed and suite == "container") else [],
                "verified_platforms": ["linux/amd64", "linux/arm64"] if (pushed and suite == "container") else [],
            },
        }
    if suite == "security":
        return {
            "rsa_absent_from_graph": True,
            "vulnerabilities_found": 0,
            "cargo_deny_passed": True,
            "sbom_component_count": 320,
            "sbom_sha256": SAMPLE_DIGEST,
        }
    raise ValueError(suite)


def write_full_bundle(
    tmp: Path,
    *,
    mode: str,
    pushed: bool = False,
    overrides: Dict[str, Any] | None = None,
    extra_suites: Dict[str, Any] | None = None,
    git_sha: str = SAMPLE_SHA,
) -> Path:
    suites_dir = tmp / "suites"
    suites_dir.mkdir(parents=True, exist_ok=True)
    suite_names = [
        "rust-quality",
        "formal-proofs",
        "infra-contracts",
        "postgres-integration",
        "binary-x86_64-unknown-linux-gnu",
        "container",
        "security",
    ]
    if mode == "local":
        suite_names = ["rust-quality", "formal-proofs", "infra-contracts", "binary-x86_64-unknown-linux-gnu"]
    elif mode in ("main", "release"):
        suite_names.extend(["container-amd64", "container-arm64"])

    def extra(filename: str, document: Dict[str, Any]) -> str:
        path = tmp / "extras" / filename
        evidence_lib.write_json(path, document)
        return evidence_lib.sha256_file(path)

    overrides = overrides or {}
    for name in suite_names:
        if name in overrides and overrides[name] is None:
            continue
        payload = overrides.get(name) or make_suite(name, sample_metrics(name, pushed=pushed, mode=mode), git_sha=git_sha)
        if mode in ("main", "release"):
            metrics = payload["metrics"]
            if name == "formal-proofs":
                metrics["formal_evidence_sha256"] = extra("evidence.json", {"formal": True})
            if name == "security":
                metrics["sbom_sha256"] = extra("cobordum-cyclonedx.json", {"bomFormat": "CycloneDX"})
            if name == "container":
                metrics["trivy"]["report_sha256"] = extra("trivy-container.json", {"Results": [{"Target": IMAGE}]})
                for arch, checksum in (("amd64", "1" * 64), ("arm64", "2" * 64)):
                    sbom_sha = extra(f"container-spdx-{arch}.json", spdx_fixture(checksum))
                    if f"linux/{arch}" in metrics["spdx"]:
                        metrics["spdx"][f"linux/{arch}"]["sha256"] = sbom_sha
        evidence_lib.write_json(suites_dir / f"{name}.json", payload)

    for name, payload in (extra_suites or {}).items():
        evidence_lib.write_json(suites_dir / f"{name}.json", payload)

    manifest_path = tmp / "evidence-manifest.json"
    sys.argv = [
        "collect_evidence.py",
        "--input-dir",
        str(suites_dir),
        "--output-manifest",
        str(manifest_path),
        "--mode",
        mode,
        "--git-sha",
        git_sha,
        "--git-ref",
        "refs/heads/main",
        "--workflow-run-id",
        "999",
    ]
    assert collect_evidence.main() == 0
    return manifest_path


class TestEvidenceTools(unittest.TestCase):
    def test_summary_rejects_missing_or_mixed_run_suites(self) -> None:
        for field in ("git_ref", "workflow_run_id", "missing"):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as td:
                suite = make_suite("security", sample_metrics("security"))
                suite[field] = "different"
                mp = write_full_bundle(
                    Path(td), mode="pr", overrides={"security": None if field == "missing" else suite}
                )
                self.assertEqual(json.loads(mp.read_text())["verdict"], "FAIL")
                errors = verify_evidence.verify_bundle(mp, mode="pr")
                reason = "Missing required suite" if field == "missing" else field
                self.assertTrue(any(reason in e for e in errors), errors)
                self.assertIn(reason, render_evidence_summary.render_markdown(mp))

    def test_trivy_requires_results_and_missing_shell_requires_specific_failure(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "trivy.json"
            for bad in ({}, {"Results": []}, {"Results": [{}]}, {"Results": [{"Target": "image", "Secrets": 0}]}):
                evidence_lib.write_json(path, bad)
                with self.assertRaises(ValueError):
                    collect_container_evidence.parse_trivy_json(path)
            evidence_lib.write_json(path, {"Results": [{"Target": "image"}]})
            self.assertEqual(collect_container_evidence.parse_trivy_json(path)["high"], 0)
            result = {"Target": "image", "Vulnerabilities": [{"Severity": "HIGH"}], "Secrets": [{}]}
            evidence_lib.write_json(path, {"Results": [result]})
            counts = collect_container_evidence.parse_trivy_json(path)
            self.assertEqual((counts["high"], counts["secrets"]), (1, 1))
        self.assertFalse(collect_container_evidence.missing_shell(125, "Cannot connect to Docker"))
        self.assertFalse(collect_container_evidence.missing_shell(126, "exec /bin/sh: permission denied"))
        self.assertTrue(collect_container_evidence.missing_shell(127, "stat /bin/sh: no such file or directory"))

    def test_overlay_roles_reject_missing_or_swapped_sandbox_workers(self) -> None:
        check = collect_infra_contracts.check_overlay_roles
        workers = [
            f"kind: Deployment\nmetadata:\n  name: cobordum-{role}-worker\n"
            f"        cobordum.io/zone: {role}-sandbox\n        - {role}-worker\n"
            f"        - secretRef:\n            name: cobordum-{role}-secrets\n"
            for role in ("llm", "exec")
        ]
        self.assertEqual(check("production", workers), [])
        self.assertTrue(check("production", workers[:1]))
        self.assertTrue(check("production", [workers[0].replace("llm-secrets", "exec-secrets"), workers[1]]))
        self.assertTrue(check("local-kind", []))
        seed = "  COBORDUM_PQC_SIGNING_SEED_B64: " + ("A" * 43) + "=\n"
        self.assertEqual(check("local-kind", [seed]), [])
        self.assertTrue(check("local-kind", [seed, "apiVersion: monitoring.coreos.com/v1"]))

    def test_every_deployment_needs_a_scraped_metrics_port(self) -> None:
        check = collect_infra_contracts.check_metrics_targets
        worker = (
            "kind: Deployment\nmetadata:\n  name: cobordum-worker\n"
            "        - containerPort: 9090\n          name: metrics\n"
        )
        monitor = "kind: PodMonitor\nmetadata:\n  name: cobordum-workers\n      values:\n      - cobordum-worker\n"
        self.assertEqual(check([worker, monitor]), [])
        self.assertEqual(check([worker]), [])
        self.assertTrue(check([worker.replace("name: metrics", "name: http"), monitor]))
        self.assertTrue(check([worker, monitor.replace("- cobordum-worker", "- cobordum-api")]))

    def test_every_route_covers_the_paths_that_clients_discover(self) -> None:
        check = collect_infra_contracts.check_public_paths
        root = Path(collect_infra_contracts.__file__).resolve().parents[2] / "deploy/k8s"
        for path in ("base/ingress.yaml", "gateway-api/httproute.yaml"):
            route = (root / path).read_text(encoding="utf-8")
            self.assertEqual(check([route]), [])
            self.assertEqual(len(check([route.replace("/oauth", "/other")])), 1)

    def test_pool_runner_requires_explicit_database_and_all_named_successes(self) -> None:
        deployment = "postgres://example.invalid/deployment"
        isolated = "postgresql://example.invalid/tests"
        ambient = {"COBORDUM_DATABASE_URL": deployment, "COBORDUM_TEST_ACCESS_DATABASE_URL": deployment}
        names = sorted(postgres_pools.REQUIRED)
        lines = [f"test {name} ... ok\n" for name in names]
        with patch.dict(os.environ, ambient, clear=True), patch.object(postgres_pools, "run_cmd") as cargo, \
                patch("builtins.print"):
            self.assertTrue(postgres_pools.run()[2])
            cargo.assert_not_called()
            os.environ["COBORDUM_TEST_POSTGRES_URL"] = isolated
            cargo.return_value = (0, "".join(lines) + "test another_case ... ok\n", "", 4.5)
            result, elapsed, errors = postgres_pools.run()
            self.assertEqual((result, elapsed, errors), ({"exit_code": 0, "passed": names}, 4.5, []))
            argv = cargo.call_args.args[0]
            self.assertTrue({"--locked", "--workspace", "--ignored", "_pools", "--test-threads=1"} <= set(argv))
            self.assertNotIn(isolated, " ".join(argv))
            env = cargo.call_args.kwargs["env"]
            self.assertNotIn("COBORDUM_DATABASE_URL", env)
            for service in ("ACCESS", "MEMORY", "MACHINE"):
                self.assertEqual(env[f"COBORDUM_TEST_{service}_DATABASE_URL"], isolated)
            self.assertEqual(os.environ["COBORDUM_DATABASE_URL"], deployment)
            for status, output in (
                (0, []), (0, lines[1:]), (0, lines + lines[:1]), (0, lines[:1] * len(lines)),
                (0, lines[1:] + [lines[0].replace("... ok", "... ignored")]), (101, lines),
            ):
                cargo.return_value = (status, "".join(output), "", 1.0)
                self.assertTrue(postgres_pools.run()[2])
            cargo.side_effect = FileNotFoundError()
            self.assertTrue(postgres_pools.run()[2])

    def test_pool_evidence_rejects_missing_names_and_inconsistent_exits(self) -> None:
        suite = "postgres-integration"
        names = sorted(postgres_pools.REQUIRED)

        def verify(data, mode):
            errors = []
            verify_evidence.verify_suite_domain_invariants(suite, data, mode, errors)
            return errors

        for mode in ("local", "pr", "main", "release"):
            metrics = sample_metrics(suite, mode=mode)
            data = make_suite(suite, metrics)
            self.assertEqual(verify(data, mode), [])
            summary = render_evidence_summary.key_metrics_summary(suite, metrics)
            self.assertIn(f"pool tests passed={len(names)}", summary)
            smoke = {k: v for k, v in metrics.items() if k != "pool_tests"}
            self.assertEqual(bool(verify(make_suite(suite, smoke), mode)), mode != "local")
            self.assertTrue(verify({**data, "metrics": smoke}, mode))
            self.assertTrue(verify({**make_suite(suite, smoke), "metrics": metrics}, mode))
            for missing in names:
                metrics["pool_tests"] = {"exit_code": 0, "passed": [n for n in names if n != missing]}
                self.assertTrue(any(missing in err for err in verify(data, mode)))
            for malformed in (None, {}, {"passed": names}, {"exit_code": False, "passed": names},
                              {"exit_code": 1, "passed": names}, {"exit_code": 0, "passed": names + [None]},
                              {"exit_code": 0, "passed": names + names[:1]}):
                metrics["pool_tests"] = malformed
                self.assertTrue(verify(data, mode), (mode, malformed))

    def test_duplicate_check_ids_and_json_fields_fail_collection_and_replay(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            formal = make_suite("formal-proofs", sample_metrics("formal-proofs"))
            formal["checks"].append(formal["checks"][-1])
            manifest = write_full_bundle(root, mode="local", overrides={"formal-proofs": formal})
            self.assertEqual(evidence_lib.read_json(manifest)["verdict"], "FAIL")
            errors = verify_evidence.verify_bundle(manifest, mode="local")
            self.assertTrue(any("check IDs" in msg for msg in errors), errors)
            manifest = write_full_bundle(root, mode="local")
            original = manifest.read_text()
            manifest.write_text(original.replace("{", '{"verdict":"FAIL",', 1))
            errors = verify_evidence.verify_bundle(manifest, mode="local")
            self.assertTrue(any("duplicate JSON key" in msg for msg in errors), errors)
            manifest.write_text(original)
            suite = root / "suites" / "formal-proofs.json"
            suite.write_text(suite.read_text().replace('"core_controls":', '"core_controls": 0, "core_controls":', 1))
            with patch.object(sys, "argv", ["collect", "--mode", "local", "--input-dir", str(root / "suites"),
                                           "--output-manifest", str(manifest), "--git-sha", SAMPLE_SHA,
                                           "--git-ref", "refs/heads/main", "--workflow-run-id", "999"]):
                collect_evidence.main()
            self.assertEqual(evidence_lib.read_json(manifest)["verdict"], "FAIL")
            errors = verify_evidence.verify_bundle(manifest, mode="local")
            self.assertTrue(any("duplicate JSON key" in msg for msg in errors), errors)

    def test_valid_bundle_passes_all_modes(self) -> None:
        for mode, pushed in (("local", False), ("pr", False), ("main", True), ("release", True)):
            with tempfile.TemporaryDirectory() as td:
                mp = write_full_bundle(Path(td), mode=mode, pushed=pushed)
                errs = verify_evidence.verify_bundle(
                    mp,
                    mode=mode,
                    expected_git_sha=SAMPLE_SHA,
                    expected_binary_targets=("x86_64-unknown-linux-gnu",),
                )
                self.assertEqual(errs, [], f"mode={mode} unexpected errors: {errs}")

    def test_smoke_checks_are_required_for_the_exercised_mode_and_target(self) -> None:
        for mode in ("local", "pr", "main", "release"):
            pushed = mode in ("main", "release")
            names = ["binary-" + t for t in package_release.TARGET_META] + ["container", "postgres-integration"]
            if pushed:
                names.extend(["container-amd64", "container-arm64"])
            for name in names:
                metrics = sample_metrics(name, mode=mode, pushed=pushed)
                if mode == "local" and name == "container":
                    metrics["trivy"] = None  # optional for a local smoke
                data = make_suite(name, metrics)
                with self.subTest(mode=mode, suite=name):
                    errors = []
                    verify_evidence.verify_suite_domain_invariants(name, data, mode, errors)
                    self.assertEqual(errors, [])
                for check in data["checks"]:
                    with self.subTest(mode=mode, suite=name, missing=check["id"]):
                        errors = []
                        partial = {**data, "checks": [c for c in data["checks"] if c != check]}
                        verify_evidence.verify_suite_domain_invariants(name, partial, mode, errors)
                        self.assertTrue(any(f"missing required check id: {check['id']}" in e for e in errors), errors)

    def test_only_macos_arm64_may_be_checked_without_running_it(self) -> None:
        ran = {"cobordum_version": "", "daemon_version": "", "http_checks_passed": False,
               "public_metrics_isolated_404": False, "audit_verify_valid": False, "daemon_lifecycle_verified": False}
        checks = [{"id": i, "status": "PASS", "duration_ms": 1.0, "details": {}}
                  for i in ("archive_extract", "binary_digests", "macos_arm64_static")]

        def problems(target: str, executed: Any, kept: List[Dict[str, Any]]) -> List[str]:
            name, errors = f"binary-{target}", []
            metrics = {**sample_metrics(name, mode="release"), **ran, "executed": executed}
            data = {**make_suite(name, metrics), "checks": kept}
            verify_evidence.verify_suite_domain_invariants(name, data, "release", errors)
            return errors

        self.assertEqual(problems("aarch64-apple-darwin", False, checks), [])
        for check in checks:
            errors = problems("aarch64-apple-darwin", False, [c for c in checks if c != check])
            self.assertTrue(any(f"missing required check id: {check['id']}" in e for e in errors), errors)
        for executed in (True, None, 0):
            self.assertTrue(problems("aarch64-apple-darwin", executed, checks))
        for target in set(package_release.TARGET_META) - {"aarch64-apple-darwin"}:
            errors = problems(target, False, checks)
            self.assertTrue(any("missing required check id: ephemeral_serve_smoke" in e for e in errors), errors)
        summary = render_evidence_summary.key_metrics_summary("binary-aarch64-apple-darwin", {**ran, "executed": False})
        self.assertIn("not run", summary)

    def test_macos_arm64_check_reads_the_load_commands(self) -> None:
        def binary(cpu: int = 0x0100000C, kind: int = 2, platform: int = 1, minimum: int = 11 << 16,
                   library: bytes = b"/usr/lib/libSystem.B.dylib", signed: bool = True) -> bytes:
            name = library + b"\0" * (8 - len(library) % 8)
            commands = [struct.pack("<6I", 0x32, 24, platform, minimum, 0, 0),
                        struct.pack("<6I", 0x0C, 24 + len(name), 24, 0, 0, 0) + name]
            if signed:
                commands.append(struct.pack("<4I", 0x1D, 16, 0, 0))
            body = b"".join(commands)
            return struct.pack("<8I", 0xFEEDFACF, cpu, 0, kind, len(commands), len(body), 0, 0) + body

        cases = [
            (binary(), None), (binary(cpu=0x01000007), "not arm64"), (binary(kind=6), "not an executable"),
            (binary(platform=2), "not macOS"), (binary(minimum=15 << 16), "oldest macOS version"),
            (binary(library=b"/usr/local/lib/libz.dylib"), "does not have"), (binary(signed=False), "no code signature"),
            (binary()[:60], "truncated"), (b"\x7fELF" + b"\0" * 60, "not a 64-bit Mach-O"),
        ]
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "binary"
            for data, expected in cases:
                with self.subTest(expected=expected):
                    path.write_bytes(data)
                    ok, reason = evidence_lib.check_macos_arm64_binary(path)
                    self.assertEqual(ok, expected is None, reason)
                    self.assertIn(expected or "system libraries only", reason)

    def test_incomplete_or_inconsistent_crate_evidence_fails_collection_and_replay(self) -> None:
        for case in ("missing_fields", "target_missing", "target_count", "crate_count", "aggregate", "boolean"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as td:
                m = sample_metrics("rust-quality")
                tests = m["tests"]
                crate = tests["by_crate"]["cobordum-cli"]
                if case == "missing_fields":
                    crate.clear()
                elif case == "target_missing":
                    crate["targets"].clear()
                elif case == "target_count":
                    crate["targets"][0]["passed"] -= 1
                elif case == "crate_count":
                    crate["filtered_out"] += 1
                elif case == "aggregate":
                    tests["total_targets"] += 1
                else:
                    crate["exit_code"] = False
                mp = write_full_bundle(Path(td), mode="local", overrides={"rust-quality": make_suite("rust-quality", m)})
                self.assertEqual(json.loads(mp.read_bytes())["verdict"], "FAIL")
                errors = verify_evidence.verify_bundle(mp, mode="local")
                self.assertTrue(any("[rust-quality]" in e for e in errors), errors)

    def test_verifier_rejects_lossy_conversion_of_evidence_counters(self) -> None:
        for suite, field, value in [
            ("formal-proofs", "sat_count", 0.9),
            ("formal-proofs", "error_count", False),
            ("formal-proofs", "total_theorems", "67"),
            ("postgres-integration", "healthz_status", 200.1),
            ("binary-aarch64-apple-darwin", "daemon_size_bytes", True),
        ]:
            with self.subTest(suite=suite, field=field):
                metrics = {**sample_metrics(suite), field: value}
                errors = []
                verify_evidence.verify_suite_domain_invariants(suite, make_suite(suite, metrics), "pr", errors)
                self.assertTrue(errors)

    def test_cd_requires_all_companions_even_without_an_extras_directory(self) -> None:
        for mode in ("main", "release"):
            with tempfile.TemporaryDirectory() as td:
                mp = write_full_bundle(Path(td), mode=mode, pushed=True)
                extras = mp.parent / "extras"
                for path in extras.glob("*.json"):
                    raw = path.read_bytes()
                    path.unlink()
                    errors = verify_evidence.verify_bundle(mp, mode=mode, expected_git_sha=SAMPLE_SHA)
                    self.assertTrue(any(f"Missing required companion extras/{path.name}" in e for e in errors), errors)
                    path.write_bytes(raw + b" ")
                    errors = verify_evidence.verify_bundle(mp, mode=mode, expected_git_sha=SAMPLE_SHA)
                    self.assertTrue(any(f"extras/{path.name} digest mismatch" in e for e in errors), errors)
                    path.write_bytes(raw)
                extras.rename(mp.parent / "hidden")
                errors = verify_evidence.verify_bundle(mp, mode=mode, expected_git_sha=SAMPLE_SHA)
                self.assertEqual(sum("Missing required companion" in e for e in errors), 5, errors)

    def test_collector_records_only_matching_container_spdx(self) -> None:
        index = {"manifests": [
            {"platform": {"os": "linux", "architecture": name.split("/")[1]}, "digest": digest}
            for name, digest in PLATFORM_DIGESTS.items()
        ]}
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "container.json"
            files = {name: Path(td) / evidence_lib.container_spdx_name(name) for name in PLATFORM_DIGESTS}
            base = [
                "collect_container_evidence.py", "--pushed", "--skip-runtime", "--ghcr-image", IMAGE,
                "--ghcr-digest", f"sha256:{SAMPLE_DIGEST}", "--ghcr-tags", "edge",
                "--image", f"{IMAGE}@sha256:{SAMPLE_DIGEST}", "--platforms", ",".join(PLATFORM_DIGESTS),
                "--output", str(out), "--git-sha", SAMPLE_SHA,
            ]
            result = (0, json.dumps(index), "", 1)

            def collect(amd64: str | None, arm64: str | None, names: tuple = tuple(PLATFORM_DIGESTS)) -> int:
                for path, checksum in zip(files.values(), (amd64, arm64)):
                    path.unlink(missing_ok=True)
                    if checksum:
                        evidence_lib.write_json(path, spdx_fixture(checksum))
                args = base + [arg for name in names for arg in ("--spdx-json", f"{name}={files[name]}")]
                with patch.object(sys, "argv", args), patch.object(
                    collect_container_evidence, "run_cmd", return_value=result
                ):
                    return collect_container_evidence.main()

            one, two = "1" * 64, "2" * 64
            for case, checksums in {
                "missing file": (one, None), "same subject": (one, one), "swapped": (two, one),
                "index subject": (one, SAMPLE_DIGEST), "unrelated": (one, "3" * 64),
            }.items():
                with self.subTest(case=case):
                    self.assertEqual(collect(*checksums), 1)
                    self.assertNotIn("spdx", json.loads(out.read_bytes())["metrics"])
            for names in ((), ("linux/amd64",), ("linux/amd64", "linux/amd64")):
                with self.subTest(names=names):
                    self.assertEqual(collect(one, two, names), 1)
            self.assertEqual(collect(one, two), 0)
            metrics = json.loads(out.read_bytes())["metrics"]
            self.assertEqual(metrics["spdx"], {
                name: {"sha256": evidence_lib.sha256_file(files[name]), "subject_digest": digest}
                for name, digest in PLATFORM_DIGESTS.items()
            })
            self.assertEqual(metrics["ghcr"]["platform_digests"], PLATFORM_DIGESTS)

    def test_spdx_requires_the_published_manifest_of_its_platform(self) -> None:
        for name, digest in PLATFORM_DIGESTS.items():
            with self.subTest(platform=name), tempfile.TemporaryDirectory() as td:
                mp = write_full_bundle(Path(td), mode="release", pushed=True)
                filename = evidence_lib.container_spdx_name(name)
                path = mp.parent / "extras" / filename
                metrics = json.loads((mp.parent / "suites" / "container.json").read_bytes())["metrics"]
                valid = spdx_fixture(digest.removeprefix("sha256:"))
                self.assertEqual(
                    evidence_lib.container_spdx_sha256(path, metrics, name), evidence_lib.sha256_file(path)
                )
                numeric = json.loads(json.dumps(valid))
                numeric["packages"][0]["checksums"][0]["checksumValue"] = int("1" * 64)
                other, = (d.removeprefix("sha256:") for d in PLATFORM_DIGESTS.values() if d != digest)
                for bad in [
                    b"invalid", b"{}", b"[]", json.dumps({**valid, "name": 1}).encode(),
                    json.dumps(numeric).encode(), json.dumps(spdx_fixture("3" * 64)).encode(),
                    json.dumps(spdx_fixture(other)).encode(), json.dumps(spdx_fixture(SAMPLE_DIGEST)).encode(),
                ]:
                    path.write_bytes(bad)
                    errors = verify_evidence.verify_bundle(mp, mode="release", expected_git_sha=SAMPLE_SHA)
                    self.assertTrue(any(f"Invalid companion extras/{filename}" in e for e in errors), errors)
                evidence_lib.write_json(path, valid)
                with self.assertRaises(ValueError):
                    evidence_lib.container_spdx_sha256(path, {**metrics, "image": "different"}, name)

    def test_cd_requires_a_recorded_inventory_for_each_platform_manifest(self) -> None:
        amd64, arm64 = PLATFORM_DIGESTS.items()
        index = f"sha256:{SAMPLE_DIGEST}"
        for subjects in (
            {}, {amd64[0]: amd64[1]}, {**PLATFORM_DIGESTS, "linux/s390x": index},
            {amd64[0]: amd64[1], arm64[0]: amd64[1]}, {amd64[0]: arm64[1], arm64[0]: amd64[1]},
            {amd64[0]: amd64[1], arm64[0]: index},
        ):
            with self.subTest(subjects=subjects), tempfile.TemporaryDirectory() as td:
                metrics = sample_metrics("container", pushed=True)
                metrics["spdx"] = {name: {"subject_digest": subject} for name, subject in subjects.items()}
                mp = write_full_bundle(
                    Path(td), mode="main", pushed=True,
                    overrides={"container": make_suite("container", metrics)},
                )
                errors = verify_evidence.verify_bundle(mp, mode="main")
                self.assertTrue(any("Invalid companion extras/container-spdx-" in e for e in errors), errors)

    def test_rejects_tampered_suite_file_digest(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            mp = write_full_bundle(p, mode="pr")
            fp = p / "suites" / "formal-proofs.json"
            fp.write_text(fp.read_text(encoding="utf-8") + " ", encoding="utf-8")
            errs = verify_evidence.verify_bundle(mp, mode="pr", expected_git_sha=SAMPLE_SHA)
            self.assertTrue(any("Tampered suite file digest" in e for e in errs), errs)

    def test_local_checkout_state_is_reported_and_bound_to_the_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = write_full_bundle(Path(td), mode="local")
            manifest = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(manifest["local_checkout"], "unknown")
            manifest["local_checkout"] = "modified"
            manifest["manifest_fingerprint_sha256"] = evidence_lib.compute_manifest_fingerprint(manifest)
            evidence_lib.write_json(path, manifest)
            self.assertEqual(verify_evidence.verify_bundle(path, mode="local"), [])
            summary = render_evidence_summary.render_markdown(path)
            self.assertIn("**Base commit**", summary)
            self.assertIn("**Local checkout**: `modified`", summary)
            manifest["local_checkout"] = "clean"
            evidence_lib.write_json(path, manifest)
            errors = verify_evidence.verify_bundle(path, mode="local")
            self.assertTrue(any("Manifest fingerprint mismatch" in e for e in errors), errors)

    def test_rejects_tampered_manifest_fingerprint(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            mp = write_full_bundle(Path(td), mode="pr")
            m = json.loads(mp.read_text(encoding="utf-8"))
            m["manifest_fingerprint_sha256"] = "0" * 64
            evidence_lib.write_json(mp, m)
            errs = verify_evidence.verify_bundle(mp, mode="pr", expected_git_sha=SAMPLE_SHA)
            self.assertTrue(any("Manifest fingerprint mismatch" in e for e in errs), errs)

    def test_rejects_missing_required_suite(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            mp = write_full_bundle(Path(td), mode="pr", overrides={"postgres-integration": None})
            errs = verify_evidence.verify_bundle(mp, mode="pr", expected_git_sha=SAMPLE_SHA)
            self.assertTrue(any("Missing required suite" in e and "postgres-integration" in e for e in errs), errs)

    def test_rejects_failed_suite_and_failed_subcheck(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad = make_suite("security", sample_metrics("security"))
            bad["checks"].append({"id": "extra", "status": "FAIL", "duration_ms": 1.0, "details": {}})
            mp = write_full_bundle(Path(td), mode="pr", overrides={"security": bad})
            errs = verify_evidence.verify_bundle(mp, mode="pr", expected_git_sha=SAMPLE_SHA)
            self.assertTrue(any("Check failed" in e for e in errs), errs)

    def test_rejects_stale_or_zero_git_sha(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            mp = write_full_bundle(Path(td), mode="pr")
            errs = verify_evidence.verify_bundle(mp, mode="pr", expected_git_sha="f" * 40)
            self.assertTrue(any("expected_git_sha" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as td:
            stale = make_suite("formal-proofs", sample_metrics("formal-proofs"), git_sha="c" * 40)
            mp = write_full_bundle(Path(td), mode="pr", overrides={"formal-proofs": stale})
            errs = verify_evidence.verify_bundle(mp, mode="pr", expected_git_sha=SAMPLE_SHA)
            self.assertTrue(any("git_sha" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as td:
            mp = write_full_bundle(Path(td), mode="pr", git_sha="0" * 40)
            errs = verify_evidence.verify_bundle(mp, mode="pr", expected_git_sha="0" * 40)
            self.assertTrue(any("Zero placeholder git_sha" in e for e in errs), errs)

    def test_rejects_zero_test_count_and_missing_required_check_ids(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            m = sample_metrics("rust-quality")
            m["tests"]["total_passed"] = 0
            bad = make_suite("rust-quality", m)
            bad["checks"] = [c for c in bad["checks"] if c["id"] != "rustfmt"]
            mp = write_full_bundle(Path(td), mode="local", overrides={"rust-quality": bad})
            errs = verify_evidence.verify_bundle(mp, mode="local", expected_git_sha=SAMPLE_SHA)
            self.assertTrue(any("total_passed must be > 0" in e for e in errs), errs)
            self.assertTrue(any("missing required check id: rustfmt" in e for e in errs), errs)

    def test_review_evidence_requires_the_inputs_controls_and_compiled_comparisons(self) -> None:
        suite = "formal-proofs"

        def verify(data):
            errors = []
            verify_evidence.verify_suite_domain_invariants(suite, data, "pr", errors)
            return errors

        template = make_suite(suite, sample_metrics(suite))
        self.assertEqual(verify(template), [])
        summary = render_evidence_summary.key_metrics_summary(suite, template["metrics"])
        self.assertIn("350 unsat in 45 files", summary)
        self.assertIn("47,756 Rust comparisons", summary)
        for check in template["checks"]:
            if "exit_code" not in check["details"]:
                continue
            for value in (1, False, None, 0.0):
                with self.subTest(check=check["id"], exit=value):
                    check["details"]["exit_code"] = value
                    self.assertTrue(any(check["id"] in e for e in verify(template)))
            check["details"]["exit_code"] = 0

        for path, replacement in [
            ((), None),
            (("expected_sha256",), SAMPLE_DIGEST),
            (("core_controls",), 61),
            (("models", "checkpoint.smt2"), None),
            (("models", "resume_stack.smt2", "sha256"), SAMPLE_DIGEST),
            (("models", "stage_context.smt2", "sat_prefixes"), 0),
            (("models", "benchmark.smt2", "sat"), 0),
            (("models", "queue.smt2", "unsat"), False),
            (("rust_comparisons", "17.resume_entry"), None),
            (("rust_comparisons", "17.resume_entry"), 700.0),
            (("rust_comparisons", "18.transition_outcome"), 1187),
        ]:
            data = json.loads(json.dumps(template))
            record = data["metrics"]
            keys = ("review", *path)
            for key in keys[:-1]:
                record = record[key]
            if replacement is None:
                del record[keys[-1]]
            else:
                record[keys[-1]] = replacement
            with self.subTest(path=path, replacement=replacement):
                self.assertTrue(any("review" in e for e in verify(data)))

    def test_rejects_formal_theorem_regression_and_missing_z3_run_check(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            m = sample_metrics("formal-proofs")
            m["unsat_count"] = 66
            m["sat_count"] = 1
            bad = make_suite("formal-proofs", m)
            bad["checks"] = [c for c in bad["checks"] if c["id"] != "z3_run_proofs"]
            mp = write_full_bundle(Path(td), mode="local", overrides={"formal-proofs": bad})
            errs = verify_evidence.verify_bundle(mp, mode="local", expected_git_sha=SAMPLE_SHA)
            self.assertTrue(any("theorem invariant violation" in e for e in errs), errs)
            self.assertTrue(any("missing required check id: z3_run_proofs" in e for e in errs), errs)

        # Reject dropping proof_09_open_factory.smt2 (8 files / 55 theorems regression)
        with tempfile.TemporaryDirectory() as td:
            m = sample_metrics("formal-proofs")
            m["proof_digests"].pop("proof_09_open_factory.smt2")
            m["proof_files"] = 8
            m["total_theorems"] = 55
            m["unsat_count"] = 55
            mp = write_full_bundle(Path(td), mode="local", overrides={"formal-proofs": make_suite("formal-proofs", m)})
            errs = verify_evidence.verify_bundle(mp, mode="local", expected_git_sha=SAMPLE_SHA)
            self.assertTrue(any("proof_files=8 < 9" in e for e in errs), errs)
            self.assertTrue(any("proof_09_open_factory.smt2" in e for e in errs), errs)

        # Reject mismatched per-file proof_digests unsat sum != total_theorems
        with tempfile.TemporaryDirectory() as td:
            m = sample_metrics("formal-proofs")
            m["proof_digests"]["proof_09_open_factory.smt2"]["expected_check_sats"] = 8
            m["proof_digests"]["proof_09_open_factory.smt2"]["unsat_count"] = 8
            mp = write_full_bundle(Path(td), mode="local", overrides={"formal-proofs": make_suite("formal-proofs", m)})
            errs = verify_evidence.verify_bundle(mp, mode="local", expected_git_sha=SAMPLE_SHA)
            self.assertTrue(any("proof_digests unsat sum=63 != total_theorems=67" in e for e in errs), errs)

        # Reject a missing example, even when the count is intact.
        with tempfile.TemporaryDirectory() as td:
            ic = sample_metrics("infra-contracts")
            ic["examples_validated"][-1] = dict(ic["examples_validated"][0])
            ic["examples_validated"][-2]["kind"] = "agent"
            mp = write_full_bundle(Path(td), mode="local", overrides={"infra-contracts": make_suite("infra-contracts", ic)})
            errs = verify_evidence.verify_bundle(mp, mode="local", expected_git_sha=SAMPLE_SHA)
            self.assertTrue(any("examples/open-factory" in e for e in errs), errs)
            self.assertTrue(any("duplicate example" in e for e in errs), errs)
            self.assertTrue(any("eval-software-factory.yaml" in e for e in errs), errs)

    def test_rejects_pr_container_bypass_high_cve_missing_trivy_and_pr_push(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            m = sample_metrics("container", pushed=True, mode="pr")
            m["non_root_uid"] = -1  # Attempt to bypass runtime check in PR mode
            m["trivy"] = None
            mp = write_full_bundle(Path(td), mode="pr", overrides={"container": make_suite("container", m)})
            errs = verify_evidence.verify_bundle(mp, mode="pr", expected_git_sha=SAMPLE_SHA)
            self.assertTrue(any("non_root_uid must be 65532" in e for e in errs), errs)
            self.assertTrue(any("missing required Trivy" in e for e in errs), errs)
            self.assertTrue(any("ghcr.pushed must be false in pr mode" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as td:
            m = sample_metrics("container", pushed=False, mode="pr")
            m["trivy"]["high"] = 1
            mp = write_full_bundle(Path(td), mode="pr", overrides={"container": make_suite("container", m)})
            errs = verify_evidence.verify_bundle(mp, mode="pr", expected_git_sha=SAMPLE_SHA)
            self.assertTrue(any("Trivy high vulnerabilities" in e for e in errs), errs)

    def test_cd_requires_both_native_suites_even_if_the_summary_ran_locally(self) -> None:
        for mode in ("main", "release"):
            for uid in (-1, 65532):
                for arch in ("container-amd64", "container-arm64"):
                    with self.subTest(mode=mode, uid=uid, arch=arch), tempfile.TemporaryDirectory() as td:
                        metrics = sample_metrics("container", pushed=True, mode=mode)
                        metrics["non_root_uid"] = uid
                        mp = write_full_bundle(
                            Path(td), mode=mode, pushed=True,
                            overrides={"container": make_suite("container", metrics), arch: None},
                        )
                        errors = verify_evidence.verify_bundle(mp, mode=mode, expected_git_sha=SAMPLE_SHA)
                        self.assertTrue(any(arch in e for e in errors), errors)

    def test_native_runtime_comparison_checks_ordered_layers_config_and_platform(self) -> None:
        layers = ["sha256:" + digit * 64 for digit in "12"]
        image = {
            "Os": "linux", "Architecture": "amd64",
            "Config": {"Entrypoint": ["/app"], "Env": ["A=B"]},
            "RootFS": {"Type": "layers", "Layers": layers},
        }
        local = container_runtime.runtime_sha256(image)
        # Registry and Docker metadata can differ without affecting the runtime.
        self.assertEqual(local, container_runtime.runtime_sha256({
            **image, "Id": "different", "RepoTags": [], "Config": {"Env": ["A=B"], "Entrypoint": ["/app"]},
        }))
        for change in [
            {"RootFS": {"Type": "layers", "Layers": layers[::-1]}},
            {"Config": {**image["Config"], "Entrypoint": ["/other"]}},
            {"Config": {**image["Config"], "Env": ["A=C"]}},
            {"Architecture": "arm64"},
        ]:
            with self.subTest(change=change):
                self.assertNotEqual(local, container_runtime.runtime_sha256({**image, **change}))
        for invalid in [[], ["bad"], None]:
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                container_runtime.runtime_sha256({**image, "RootFS": {"Type": "layers", "Layers": invalid}})

    def test_native_binding_reads_only_the_pushed_runtime_by_digest(self) -> None:
        pushed = "sha256:" + "8" * 64
        digest = PLATFORM_DIGESTS["linux/arm64"]
        child = {"platform": {"os": "linux", "architecture": "arm64"}, "digest": digest}
        attestation = {"platform": {"os": "unknown", "architecture": "unknown"}, "digest": "sha256:" + "0" * 64}
        image = {
            "Os": "linux", "Architecture": "arm64", "Config": {"User": "65532:65532"},
            "RootFS": {"Type": "layers", "Layers": ["sha256:" + "4" * 64]},
        }
        for children, pull_rc, remote, valid in [
            ([attestation, child], 0, image, True),
            ([attestation], 0, image, False),
            ([child, child], 0, image, False),
            ([{**child, "digest": "bad"}], 0, image, False),
            ([{**child, "platform": {"os": "linux", "architecture": "amd64"}}], 0, image, False),
            ([child], 1, image, False),
            ([child], 0, {**image, "Config": {"User": "0"}}, False),
        ]:
            with self.subTest(children=children, pull=pull_rc, valid=valid), tempfile.TemporaryDirectory() as td:
                path = Path(td) / "native.json"
                metrics = {"runtime_platform": "linux/arm64", "runtime_sha256": container_runtime.runtime_sha256(image)}
                suite = make_suite("container-arm64", metrics)
                check = "published_runtime_matches_local"
                suite["checks"] = [c for c in suite["checks"] if c["id"] != check]
                evidence_lib.write_json(path, suite)
                args = ["container_runtime.py", "--suite", str(path), "--image", IMAGE,
                        "--digest", pushed, "--platform", "linux/arm64"]
                commands = [
                    (0, json.dumps({"manifests": children}), "", 1),
                    (pull_rc, "", "pull failed", 1),
                    (0, json.dumps([remote]), "", 1),
                ]
                with patch.object(sys, "argv", args), patch.object(container_runtime, "run_cmd", side_effect=commands) as run:
                    self.assertEqual(container_runtime.main(), 0 if valid else 1)
                result = json.loads(path.read_bytes())
                self.assertEqual(result["status"], "PASS" if valid else "FAIL")
                self.assertEqual(result["checks"][-1]["id"], check)
                self.assertEqual(result["checks"][-1]["status"], result["status"])
                if valid:
                    ref = f"{IMAGE}@{digest}"
                    self.assertEqual(result["metrics"]["runtime_manifest"], ref)
                    self.assertEqual(result["metrics"]["published_runtime_sha256"], metrics["runtime_sha256"])
                    self.assertEqual([call.args[0] for call in run.call_args_list], [
                        ["docker", "buildx", "imagetools", "inspect", "--raw", f"{IMAGE}@{pushed}"],
                        ["docker", "pull", "--platform", "linux/arm64", ref],
                        ["docker", "image", "inspect", ref],
                    ])
                elif pull_rc:
                    self.assertEqual(run.call_count, 2)
                elif children != [child]:
                    self.assertEqual(run.call_count, 1)

    def test_cd_binds_tested_runtimes_to_the_merged_index(self) -> None:
        for field, altered in [
            ("runtime_manifest", f"{IMAGE}@{PLATFORM_DIGESTS['linux/amd64']}"),
            ("runtime_manifest", f"{IMAGE}-stale@{PLATFORM_DIGESTS['linux/arm64']}"),
            ("runtime_sha256", "9" * 64),
            ("published_runtime_sha256", "9" * 64),
            ("published_runtime_sha256", None),
        ]:
            with self.subTest(field=field, altered=altered), tempfile.TemporaryDirectory() as td:
                arm = sample_metrics("container-arm64")
                arm[field] = altered
                mp = write_full_bundle(
                    Path(td), mode="release", pushed=True,
                    overrides={"container-arm64": make_suite("container-arm64", arm)},
                )
                errors = verify_evidence.verify_bundle(mp, mode="release")
                self.assertTrue(any("container-arm64" in e and "runtime" in e for e in errors), errors)

    def test_cd_rejects_non_distinct_or_unexpected_runtime_manifests(self) -> None:
        for replacement in [
            {"linux/arm64": PLATFORM_DIGESTS["linux/amd64"]},
            {"linux/arm64": f"sha256:{SAMPLE_DIGEST}"},
            {"linux/extra": "sha256:" + "3" * 64},
        ]:
            with self.subTest(replacement=replacement), tempfile.TemporaryDirectory() as td:
                metrics = sample_metrics("container", pushed=True, mode="main")
                manifests = {**PLATFORM_DIGESTS, **replacement}
                metrics["ghcr"].update(platform_digests=manifests, verified_platforms=sorted(manifests))
                mp = write_full_bundle(
                    Path(td), mode="main", pushed=True,
                    overrides={"container": make_suite("container", metrics)},
                )
                errors = verify_evidence.verify_bundle(mp, mode="main")
                self.assertTrue(any("invalid published image or platform digests" in e for e in errors), errors)

    def test_release_tags_move_only_to_the_verified_digest(self) -> None:
        digest = f"sha256:{SAMPLE_DIGEST}"
        suite = make_suite("container", sample_metrics("container", pushed=True, mode="main"))
        ghcr = suite["metrics"]["ghcr"]

        def run(document: Dict[str, Any], *resolved: str, image: str = IMAGE, wanted: str = digest) -> tuple:
            results = [(0, "", "", 1), *((0, json.dumps(d) + "\n", "", 1) for d in resolved)]
            with tempfile.TemporaryDirectory() as td:
                path = Path(td) / "container.json"
                evidence_lib.write_json(path, document)
                args = ["promote_tags.py", "--suite", str(path), "--image", image, "--digest", wanted]
                with patch.object(sys, "argv", args), patch.object(
                    container_runtime, "run_cmd", side_effect=results
                ) as cmd:
                    return promote_tags.main(), [call.args[0] for call in cmd.call_args_list]

        code, commands = run(suite, digest, digest)
        self.assertEqual(code, 0)
        self.assertEqual(commands[0], [
            "docker", "buildx", "imagetools", "create", "-t", f"{IMAGE}:main", "-t", f"{IMAGE}:edge",
            f"{IMAGE}@{digest}",
        ])
        self.assertEqual([c[4] for c in commands[1:]], [f"{IMAGE}:main", f"{IMAGE}:edge"])
        self.assertEqual(run(suite, digest, PLATFORM_DIGESTS["linux/amd64"])[0], 1)

        def tagged(tags: Any) -> Dict[str, Any]:
            return {**suite, "metrics": {**suite["metrics"], "ghcr": {**ghcr, "tags": tags}}}

        # Nothing may reach the registry when the request differs from the evidence.
        for case, result in {
            "no tags": run(tagged([])),
            "invalid tag": run(tagged(["edge", "a:b"])),
            "failed suite": run({**suite, "status": "FAIL"}),
            "native suite": run({**suite, "suite": "container-amd64"}),
            "other image": run(suite, image=IMAGE + "-other"),
            "other digest": run(suite, wanted=PLATFORM_DIGESTS["linux/arm64"]),
            "malformed digest": run(suite, wanted="sha256:abc"),
        }.items():
            with self.subTest(case=case):
                self.assertEqual(result, (1, []))

    def test_workflows_cannot_move_release_tags_before_the_evidence_gate(self) -> None:
        create = 'docker buildx imagetools create -t "${IMAGE}:candidate-${GITHUB_RUN_ID}" "${IMAGE}@${digest}"'
        promote = "python3 scripts/ci/promote_tags.py --suite container.json"
        gated = "    needs: [docker, cd-evidence-gate]\n"
        for header, command, valid in [
            ("", create, True),
            ("", 'docker buildx imagetools create "${tag_args[@]}" "${IMAGE}@${digest}"', False),
            ("", create.replace("create", 'create -t "${IMAGE}:latest"'), False),
            (gated, promote, True),
            ("    needs: [docker]\n", promote, False),
            ("", promote, False),
            (gated + "    if: always()\n", promote, False),
        ]:
            with self.subTest(header=header, command=command), tempfile.TemporaryDirectory() as td:
                path = Path(td) / ".github" / "workflows" / "cd.yml"
                path.parent.mkdir(parents=True)
                path.write_text(
                    "permissions: {}\njobs:\n  cd-evidence-gate:\n    if: always()\n    steps: []\n"
                    f"  tags:\n{header}    steps:\n      - run: |\n          {command}\n", encoding="utf-8",
                )
                errors = check_workflows.check_workflows(Path(td))
                self.assertEqual(errors == [], valid, errors)

    def test_clean_container_shutdown_requires_successful_stop_and_confirmed_exit(self) -> None:
        stopped = {"Status": "exited", "Running": False, "ExitCode": 0, "OOMKilled": False}
        for stop_rc, inspect_rc, state, expected in [
            (0, 0, stopped, True),
            (1, 0, stopped, False),
            (0, 1, stopped, False),
            (0, 0, {**stopped, "Running": True}, False),
            (0, 0, {**stopped, "Status": "running"}, False),
            (0, 0, {**stopped, "ExitCode": 137}, False),
            (0, 0, {**stopped, "OOMKilled": True}, False),
            (0, 0, {**stopped, "ExitCode": False}, False),
            (0, 0, None, False),
            (0, 0, "", False),
        ]:
            payload = state if isinstance(state, str) else json.dumps(state)
            commands = [(stop_rc, "", "", 1), (inspect_rc, payload, "", 1)]
            with self.subTest(commands=commands), patch.object(
                collect_container_evidence, "run_cmd", side_effect=commands
            ) as run:
                self.assertIs(collect_container_evidence.stop_cleanly("test-app"), expected)
                self.assertEqual(run.call_args_list[0].args[0], ["docker", "stop", "-t", "35", "test-app"])

    def test_rejects_musl_without_static_verification_and_untracked_suite_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            musl = sample_metrics("binary-x86_64-unknown-linux-musl", mode="release")
            musl["static_musl_verified"] = False
            mp = write_full_bundle(
                p,
                mode="release",
                pushed=True,
                extra_suites={"binary-x86_64-unknown-linux-musl": make_suite("binary-x86_64-unknown-linux-musl", musl)},
            )
            # Drop an untracked suite JSON into suites/
            (p / "suites" / "rogue.json").write_text("{}", encoding="utf-8")
            errs = verify_evidence.verify_bundle(mp, mode="release", expected_git_sha=SAMPLE_SHA)
            self.assertTrue(any("static_musl_verified must be true" in e for e in errs), errs)
            self.assertTrue(any("Untracked suite file" in e for e in errs), errs)

    def test_rejects_tampered_artifact_on_disk_and_path_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            art_file = p / "sbom.json"
            art_file.write_text('{"ok": true}', encoding="utf-8")
            sec = make_suite("security", sample_metrics("security"))
            sec["artifacts"] = [
                {"name": "sbom.json", "path": "sbom.json", "sha256": evidence_lib.sha256_file(art_file), "size_bytes": art_file.stat().st_size}
            ]
            mp = write_full_bundle(p, mode="pr", overrides={"security": sec})
            # Tamper artifact on disk after bundle creation
            art_file.write_text('{"ok": false}', encoding="utf-8")
            errs = verify_evidence.verify_bundle(mp, mode="pr", expected_git_sha=SAMPLE_SHA)
            self.assertTrue(any("Tampered artifact on disk" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            mp = write_full_bundle(p, mode="main", pushed=True)
            extras = p / "extras"
            (extras / "cobordum-cyclonedx.json").write_text('{"tampered": true}', encoding="utf-8")
            errs = verify_evidence.verify_bundle(mp, mode="main", expected_git_sha=SAMPLE_SHA)
            self.assertTrue(any("extras/cobordum-cyclonedx.json" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as td:
            mp = write_full_bundle(Path(td), mode="local")
            m = json.loads(mp.read_text(encoding="utf-8"))
            m["suites"][0]["file"] = "../escape.json"
            m["manifest_fingerprint_sha256"] = evidence_lib.compute_manifest_fingerprint(m)
            evidence_lib.write_json(mp, m)
            errs = verify_evidence.verify_bundle(mp, mode="local", expected_git_sha=SAMPLE_SHA)
            self.assertTrue(any("Unsafe or traversal" in e for e in errs), errs)

    def test_strip_rust_comments_handles_char_quote_before_unsafe(self) -> None:
        code = "fn f(c: char) { if c == '\"' { unsafe { std::ptr::null::<u8>(); } } }\n"
        cleaned = evidence_lib.strip_rust_comments_and_strings(code)
        self.assertIn("unsafe", cleaned)
        lifetime_code = "fn g<'a>(s: &'a str) -> &'static str { \"unsafe\" }\n"
        cleaned2 = evidence_lib.strip_rust_comments_and_strings(lifetime_code)
        self.assertNotIn("unsafe", cleaned2)

    def test_extract_archive_rejects_tar_and_zip_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            bad_tar = p / "evil.tar.gz"
            with tarfile.open(bad_tar, "w:gz") as tf:
                info = tarfile.TarInfo("link")
                info.type = tarfile.SYMTYPE
                info.linkname = "/tmp"
                tf.addfile(info)
            with self.assertRaises(ValueError):
                collect_binary_smoke.extract_archive(bad_tar, p / "out1")

            bad_zip = p / "evil.zip"
            with zipfile.ZipFile(bad_zip, "w") as zf:
                zi = zipfile.ZipInfo("link")
                zi.external_attr = (0o120777 << 16)
                zf.writestr(zi, "/tmp")
            with self.assertRaises(ValueError):
                collect_binary_smoke.extract_archive(bad_zip, p / "out2")

    def test_static_elf_inspector_and_docker_top_parser(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # Minimal synthetic ELF64 with 1 PT_LOAD (1) program header -> static
            elf_static = Path(td) / "static.elf"
            hdr = bytearray(64)
            hdr[0:4] = b"\x7fELF"
            hdr[4] = 2  # ELF64
            hdr[5] = 1  # little-endian
            struct.pack_into("<Q", hdr, 32, 64)  # e_phoff = 64
            struct.pack_into("<HH", hdr, 54, 56, 1)  # e_phentsize=56, e_phnum=1
            ph_load = bytearray(56)
            struct.pack_into("<I", ph_load, 0, 1)  # PT_LOAD
            elf_static.write_bytes(bytes(hdr) + bytes(ph_load))
            ok, _ = evidence_lib.is_static_elf_binary(elf_static)
            self.assertTrue(ok)

            # Synthetic static-PIE ELF64 with PT_DYNAMIC containing ONLY DT_RELA (7) + DT_NULL (0) -> PASS
            elf_pie = Path(td) / "static_pie.elf"
            hdr_pie = bytearray(64)
            hdr_pie[0:4] = b"\x7fELF"
            hdr_pie[4] = 2
            hdr_pie[5] = 1
            struct.pack_into("<Q", hdr_pie, 32, 64)
            struct.pack_into("<HH", hdr_pie, 54, 56, 1)
            ph_dyn = bytearray(56)
            struct.pack_into("<I", ph_dyn, 0, 2)  # PT_DYNAMIC
            struct.pack_into("<Q", ph_dyn, 8, 120)  # p_offset = 64 + 56
            struct.pack_into("<Q", ph_dyn, 32, 32)  # p_filesz = 2 * 16
            dyn_pie = struct.pack("<qQqQ", 7, 0x1000, 0, 0)  # DT_RELA + DT_NULL
            elf_pie.write_bytes(bytes(hdr_pie) + bytes(ph_dyn) + dyn_pie)
            ok_pie, _ = evidence_lib.is_static_elf_binary(elf_pie)
            self.assertTrue(ok_pie)

            # Synthetic ELF64 with PT_DYNAMIC containing DT_NEEDED (1) -> FAIL
            elf_needed = Path(td) / "dyn_needed.elf"
            dyn_needed = struct.pack("<qQqQ", 1, 42, 0, 0)  # DT_NEEDED + DT_NULL
            elf_needed.write_bytes(bytes(hdr_pie) + bytes(ph_dyn) + dyn_needed)
            ok_needed, _ = evidence_lib.is_static_elf_binary(elf_needed)
            self.assertFalse(ok_needed)

            # Synthetic ELF64 with PT_INTERP (3) -> FAIL
            elf_dyn = Path(td) / "dyn.elf"
            ph_interp = bytearray(56)
            struct.pack_into("<I", ph_interp, 0, 3)  # PT_INTERP
            elf_dyn.write_bytes(bytes(hdr) + bytes(ph_interp))
            ok2, _ = evidence_lib.is_static_elf_binary(elf_dyn)
            self.assertFalse(ok2)

        top_out = "PID    UID    GID   COMMAND\n12345  65532  65532 cobordum\n"
        self.assertEqual(collect_container_evidence.parse_uid_from_docker_top(top_out), 65532)

    def test_secret_redaction(self) -> None:
        raw = "connect postgres://cobordum:supersecret@pg:5432/db failed Bearer tok_1234567890 cbdm_abcdef123456"
        red = evidence_lib.redact_secrets(raw)
        self.assertNotIn("supersecret", red)
        self.assertNotIn("tok_1234567890", red)
        self.assertNotIn("cbdm_abcdef123456", red)
        for kind in ("pat", "org", "daemon", "oauth"):
            token = f"cobordum_{kind}_v1_{'A' * 43}_123456"
            self.assertNotIn(token, evidence_lib.redact_secrets(f'{{"token": "{token}"}}'))
        keys = 'COBORDUM_SECRET_ENCRYPTION_KEYS={"key": "fixture"}'
        self.assertNotIn("fixture", evidence_lib.redact_secrets(keys))

    def test_package_release_manifest_enforces_expected_targets_and_no_stray_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            fake_cli = p / "cobordum"
            fake_daemon = p / "cobordum-daemon"
            fake_cli.write_bytes(b"cli-binary")
            fake_daemon.write_bytes(b"daemon-binary")
            out_dir = p / "dist"

            sys.argv = [
                "package_release.py",
                "package",
                "--target",
                "x86_64-unknown-linux-musl",
                "--version",
                "0.1.0",
                "--cobordum-bin",
                str(fake_cli),
                "--daemon-bin",
                str(fake_daemon),
                "--out-dir",
                str(out_dir),
            ]
            self.assertEqual(package_release.main(), 0)

            # Missing expected target must fail closed
            sys.argv = [
                "package_release.py",
                "manifest",
                "--assets-dir",
                str(out_dir),
                "--version",
                "0.1.0",
                "--tag",
                "v0.1.0",
                "--download-base-url",
                "https://example.invalid/dl",
                "--expected-targets",
                "x86_64-unknown-linux-musl,aarch64-apple-darwin",
            ]
            self.assertNotEqual(package_release.main(), 0)

            # Stray file must fail closed
            (out_dir / "stray.tmp").write_text("oops", encoding="utf-8")
            sys.argv = [
                "package_release.py",
                "manifest",
                "--assets-dir",
                str(out_dir),
                "--version",
                "0.1.0",
                "--tag",
                "v0.1.0",
                "--download-base-url",
                "https://example.invalid/dl",
                "--expected-targets",
                "x86_64-unknown-linux-musl",
            ]
            self.assertNotEqual(package_release.main(), 0)
            self.assertTrue((out_dir / "target-meta-x86_64-unknown-linux-musl.json").exists())
            self.assertFalse((out_dir / "release-manifest.json").exists())

    def test_release_checks_installer_sidecars_and_both_smoked_binaries_before_publishing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            assets = root / "dist"
            cli, daemon = root / "cli", root / "daemon"
            cli.write_bytes(b"cli fixture")
            daemon.write_bytes(b"daemon fixture")
            target = "aarch64-apple-darwin"
            args = Namespace(
                target=target, version="0.1.0", cobordum_bin=cli, daemon_bin=daemon, out_dir=assets,
                git_sha=SAMPLE_SHA, tag="v0.1.0", expected_targets=target, assets_dir=assets, evidence_dir=root,
                download_base_url="https://example.invalid", container_image="", container_digest="",
            )
            self.assertEqual(package_release.cmd_package(args), 0)
            meta_path = assets / f"target-meta-{target}.json"
            meta = json.loads(meta_path.read_text())
            name = f"binary-{target}"
            metrics = sample_metrics(name, mode="release")
            for binary, record in (
                ("archive", meta["archive"]), ("cobordum", meta["binaries"]["cobordum"]),
                ("daemon", meta["binaries"]["cobordum-daemon"]),
            ):
                for field in ("sha256", "size_bytes"):
                    metrics[f"{binary}_{field}"] = record[field]
            suite_path = root / f"{name}.json"
            evidence_lib.write_json(suite_path, make_suite(name, metrics))
            for sidecar in assets.glob("*.sha256"):
                valid = sidecar.read_bytes()
                sidecar.unlink()
                self.assertNotEqual(package_release.cmd_manifest(args), 0)
                sidecar.write_bytes(b"0" * 64 + b"  wrong\n")
                self.assertNotEqual(package_release.cmd_manifest(args), 0)
                sidecar.write_bytes(valid)
            extra = assets / "extra.sha256"
            extra.write_text("extra")
            self.assertNotEqual(package_release.cmd_manifest(args), 0)
            extra.unlink()
            for field in ("daemon_sha256", "cobordum_sha256", "archive_size_bytes"):
                evidence_lib.write_json(suite_path, make_suite(name, {**metrics, field: "invalid"}))
                self.assertNotEqual(package_release.cmd_manifest(args), 0)
                self.assertTrue(meta_path.exists())
                self.assertFalse((assets / "release-manifest.json").exists())
            evidence_lib.write_json(suite_path, make_suite(name, metrics))
            args.container_image = IMAGE
            args.container_digest = f"sha256:{SAMPLE_DIGEST}"
            spdx, spdx_arm = (assets / f"cobordum-container-spdx-{arch}.sbom.json" for arch in ("amd64", "arm64"))
            evidence_lib.write_json(spdx, spdx_fixture())
            evidence_lib.write_json(spdx_arm, spdx_fixture("2" * 64))
            container = sample_metrics("container", pushed=True, mode="release")
            for platform, path in (("linux/amd64", spdx), ("linux/arm64", spdx_arm)):
                container["spdx"][platform]["sha256"] = evidence_lib.sha256_file(path)
            evidence_lib.write_json(root / "container.json", make_suite("container", container))
            spdx.write_bytes(spdx.read_bytes() + b" ")
            self.assertNotEqual(package_release.cmd_manifest(args), 0)
            evidence_lib.write_json(spdx, spdx_fixture())
            arm = spdx_arm.read_bytes()
            spdx_arm.unlink()
            self.assertNotEqual(package_release.cmd_manifest(args), 0)
            spdx_arm.write_bytes(spdx.read_bytes())
            self.assertNotEqual(package_release.cmd_manifest(args), 0)
            spdx_arm.write_bytes(arm)
            args.container_image = IMAGE + "-stale"
            self.assertNotEqual(package_release.cmd_manifest(args), 0)
            self.assertFalse((assets / "release-manifest.json").exists())
            args.container_image = IMAGE
            stale = json.loads(json.dumps(container))
            stale["spdx"]["linux/arm64"]["subject_digest"] = args.container_digest
            evidence_lib.write_json(root / "container.json", make_suite("container", stale))
            self.assertNotEqual(package_release.cmd_manifest(args), 0)
            evidence_lib.write_json(root / "container.json", make_suite("container", container))
            self.assertEqual(package_release.cmd_manifest(args), 0)
            released = json.loads((assets / "release-manifest.json").read_bytes())["container"]
            self.assertEqual(released["digest"], args.container_digest)
            self.assertEqual(released["spdx"], {
                platform: {"filename": path.name, **container["spdx"][platform]}
                for platform, path in (("linux/amd64", spdx), ("linux/arm64", spdx_arm))
            })
            self.assertFalse(meta_path.exists())
            checksums = (assets / "SHA256SUMS.txt").read_text()
            for sidecar in [*assets.glob("*.sha256"), spdx, spdx_arm]:
                self.assertIn(f"{evidence_lib.sha256_file(sidecar)}  {sidecar.name}\n", checksums)

    def test_cargo_test_output_parser_and_openapi_and_markdown_cap(self) -> None:
        sample = (
            "     Running unittests src/lib.rs (target/debug/deps/cobordum_domain-abc)\n"
            "test result: ok. 42 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.12s\n"
            "   Doc-tests cobordum_domain\n"
            "test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 2 filtered out; finished in 0.05s\n"
        )
        parsed = evidence_lib.parse_cargo_test_output(sample)
        self.assertEqual(parsed["passed"], 45)
        self.assertEqual([t["name"] for t in parsed["targets"]], ["src/lib.rs", "doc-tests cobordum_domain"])
        # The Rust toolchain action sets CARGO_TERM_COLOR=always, including for pipes.
        colored = sample.replace("     Running", "\x1b[1m\x1b[92m     Running\x1b[0m")
        colored = colored.replace("   Doc-tests", "\x1b[1m\x1b[92m   Doc-tests\x1b[0m")
        colored = colored.replace("ok.", "\x1b[32mok\x1b[0m.")
        self.assertEqual(evidence_lib.parse_cargo_test_output(colored), parsed)

        with tempfile.TemporaryDirectory() as td:
            mp = write_full_bundle(Path(td), mode="main", pushed=True)
            md_capped = render_evidence_summary.render_markdown(mp, max_bytes=400)
            self.assertLessEqual(len(md_capped.encode("utf-8")), 400)

    def test_workflow_hygiene_checker_catches_all_hazards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            wf = root / ".github" / "workflows" / "bad.yml"
            wf.parent.mkdir(parents=True)
            wf.write_text(
                "name: bad\n"
                "on:\n  pull_request_target:\n"
                "jobs:\n"
                "  call_reusable:\n"
                "    uses: ./.github/workflows/_sub.yml\n"
                "  j:\n"
                "    runs-on: ubuntu-24.04\n"
                "    container:\n"
                "      image: rust:1.100.1-bookworm\n"
                "    steps:\n"
                "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n"
                "      - uses: actions/cache@v4\n"
                "      - run: | # comment\n          echo ${{ format('{0}', github.head_ref) }}\n",
                encoding="utf-8",
            )
            (root / ".github" / "workflows" / "_sub.yml").write_text("permissions: {}\n", encoding="utf-8")
            errs = check_workflows.check_workflows(root)
            self.assertTrue(any("pull_request_target" in e for e in errs), errs)
            self.assertTrue(any("permissions: {}" in e for e in errs), errs)
            self.assertTrue(any("calls a reusable workflow" in e for e in errs), errs)
            self.assertTrue(any("persist-credentials: false" in e for e in errs), errs)
            self.assertTrue(any("digest-pinned" in e for e in errs), errs)
            self.assertTrue(any("40-char commit SHA" in e for e in errs), errs)
            self.assertTrue(any("GitHub expression interpolated in run block" in e for e in errs), errs)


if __name__ == "__main__":
    unittest.main()
