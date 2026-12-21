#!/usr/bin/env python3
"""Self-test suite proving Cobordum's fail-closed evidence verifier, packager, and security linters."""

from __future__ import annotations

import io
import json
import struct
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from typing import Any, Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_workflows  # noqa: E402
import collect_binary_smoke  # noqa: E402
import collect_container_evidence  # noqa: E402
import collect_evidence  # noqa: E402
import evidence_lib  # noqa: E402
import package_release  # noqa: E402
import render_evidence_summary  # noqa: E402
import verify_evidence  # noqa: E402

SAMPLE_SHA = "a" * 40
SAMPLE_DIGEST = "b" * 64


def sample_checks_for(suite: str, status: str = "PASS") -> List[Dict[str, Any]]:
    req_ids = verify_evidence.REQUIRED_CHECK_IDS.get(suite, [f"{suite}_ok"])
    return [{"id": cid, "status": status, "duration_ms": 10.0, "details": {}} for cid in req_ids]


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
        "checks": sample_checks_for(suite, status=status),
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
                "total_passed": 250,
                "total_failed": 0,
                "by_crate": {c: {"exit_code": 0, "passed": 10, "failed": 0} for c in evidence_lib.EXPECTED_WORKSPACE_CRATES},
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
                {"file": "examples/open-factory", "kind": "factory", "valid": True, "hash": SAMPLE_DIGEST},
            ],
        }
    if suite == "postgres-integration":
        return {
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
        return {
            "config_user": "65532:65532",
            "non_root_uid": 65532,
            "distroless_no_shell": True,
            "public_metrics_isolated_404": True,
            "audit_verify_fail_closed_rejected": True,
            "audit_verify_valid": True,
            "graceful_sigterm_exit_zero": True,
            "trivy": {"critical": 0, "high": 0, "medium": 0, "low": 0, "secrets": 0, "report_sha256": SAMPLE_DIGEST},
            "ghcr": {
                "pushed": pushed if suite == "container" else False,
                "image": "ghcr.io/cobordum/cobordum",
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

    overrides = overrides or {}
    for name in suite_names:
        if name in overrides and overrides[name] is None:
            continue
        payload = overrides.get(name) or make_suite(name, sample_metrics(name, pushed=pushed, mode=mode), git_sha=git_sha)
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

    def test_rejects_tampered_suite_file_digest(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            mp = write_full_bundle(p, mode="pr")
            fp = p / "suites" / "formal-proofs.json"
            fp.write_text(fp.read_text(encoding="utf-8") + " ", encoding="utf-8")
            errs = verify_evidence.verify_bundle(mp, mode="pr", expected_git_sha=SAMPLE_SHA)
            self.assertTrue(any("Tampered suite file digest" in e for e in errs), errs)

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

        # Reject infra-contracts missing examples/open-factory or < 7 examples
        with tempfile.TemporaryDirectory() as td:
            ic = sample_metrics("infra-contracts")
            ic["examples_validated"] = [e for e in ic["examples_validated"] if e["file"] != "examples/open-factory"]
            mp = write_full_bundle(Path(td), mode="local", overrides={"infra-contracts": make_suite("infra-contracts", ic)})
            errs = verify_evidence.verify_bundle(mp, mode="local", expected_git_sha=SAMPLE_SHA)
            self.assertTrue(any("examples/open-factory" in e for e in errs), errs)
            self.assertTrue(any(">= 7 valid manifests" in e for e in errs), errs)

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

    def test_rejects_main_container_skip_runtime_without_both_arch_suites(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            m = sample_metrics("container", pushed=True, mode="main")
            m["non_root_uid"] = -1
            mp = write_full_bundle(
                Path(td),
                mode="main",
                pushed=True,
                overrides={"container": make_suite("container", m)},
                extra_suites={"container-amd64": make_suite("container-amd64", sample_metrics("container-amd64"))},
            )
            errs = verify_evidence.verify_bundle(mp, mode="main", expected_git_sha=SAMPLE_SHA)
            self.assertTrue(any("container-arm64" in e for e in errs), errs)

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
            extras.mkdir()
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

    def test_cargo_test_output_parser_and_openapi_and_markdown_cap(self) -> None:
        sample = (
            "     Running unittests src/lib.rs (target/debug/deps/cobordum_domain-abc)\n"
            "test result: ok. 42 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.12s\n"
            "   Doc-tests cobordum_domain\n"
            "test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 2 filtered out; finished in 0.05s\n"
        )
        parsed = evidence_lib.parse_cargo_test_output(sample)
        self.assertEqual(parsed["passed"], 45)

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
