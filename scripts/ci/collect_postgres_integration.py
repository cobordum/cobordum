#!/usr/bin/env python3
"""Collect live PostgreSQL 17 production-mode integration evidence."""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parent))
import postgres_pools  # noqa: E402
from evidence_lib import (  # noqa: E402
    build_suite_envelope,
    detect_git_metadata,
    generate_ci_prod_env,
    http_get,
    pick_free_ports,
    repo_root,
    run_cmd,
    wait_for_http_ok,
    write_json,
)


def main() -> int:
    parser = argparse.ArgumentParser(description="Collect live PostgreSQL 17 integration evidence")
    parser.add_argument("--output", required=True, help="Path to output postgres-integration.json")
    parser.add_argument("--cobordum-bin", required=True, help="Path to compiled cobordum binary")
    parser.add_argument("--database-url", default=os.environ.get("COBORDUM_DATABASE_URL", ""))
    parser.add_argument("--with-pool-tests", action="store_true",
                        help="Also test independent connections to a disposable COBORDUM_TEST_POSTGRES_URL")
    parser.add_argument("--git-sha", default=None)
    parser.add_argument("--git-ref", default=None)
    parser.add_argument("--workflow-run-id", default=os.environ.get("GITHUB_RUN_ID", "local"))
    args = parser.parse_args()

    root = repo_root()
    git_sha, git_ref = detect_git_metadata(root, args.git_sha, args.git_ref)
    suite_t0 = time.perf_counter()

    checks: List[Dict[str, Any]] = []
    errors: List[str] = []

    db_url = args.database_url.strip()
    parsed_url = urllib.parse.urlparse(db_url)
    metrics: Dict[str, Any] = {
        "postgres_host": parsed_url.hostname or "unknown",
        "migrate_first_ms": 0.0,
        "migrate_idempotent_ms": 0.0,
        "healthz_status": 0,
        "readyz_pqc_signer": "",
        "openapi_bytes": 0,
        "public_metrics_isolated_404": False,
        "internal_metrics_lines": 0,
        "audit_verify_fail_closed_rejected": False,
        "audit_verify_valid": False,
        "audit_entries_verified": 0,
    }

    if not db_url.startswith(("postgres://", "postgresql://")):
        errors.append("Missing postgres:// COBORDUM_DATABASE_URL")
        envelope = build_suite_envelope(
            suite="postgres-integration",
            git_sha=git_sha,
            git_ref=git_ref,
            workflow_run_id=args.workflow_run_id,
            duration_ms=(time.perf_counter() - suite_t0) * 1000.0,
            checks=[{"id": "postgres_url_present", "status": "FAIL", "duration_ms": 0.0, "details": {}}],
            metrics=metrics,
            artifacts=[],
            errors=errors,
        )
        write_json(Path(args.output), envelope)
        return 1

    # Pass DB URL and secrets strictly via env (never CLI argv)
    prod_env, _ = generate_ci_prod_env()
    prod_env["COBORDUM_DATABASE_URL"] = db_url

    # 1. First migration
    rc1, out1, err1, dur1 = run_cmd([args.cobordum_bin, "migrate"], cwd=root, env=prod_env)
    metrics["migrate_first_ms"] = dur1
    checks.append(
        {"id": "postgres_migrate_first", "status": "PASS" if rc1 == 0 else "FAIL", "duration_ms": dur1, "details": {"exit_code": rc1}}
    )
    if rc1 != 0:
        errors.append(f"First postgres migrate failed (rc={rc1}): {(err1 or out1).strip()[:400]}")

    # 2. Second migration (idempotency)
    rc2, out2, err2, dur2 = run_cmd([args.cobordum_bin, "migrate"], cwd=root, env=prod_env)
    metrics["migrate_idempotent_ms"] = dur2
    checks.append(
        {"id": "postgres_migrate_idempotent", "status": "PASS" if rc2 == 0 else "FAIL", "duration_ms": dur2, "details": {"exit_code": rc2}}
    )
    if rc2 != 0:
        errors.append(f"Idempotent postgres migrate failed (rc={rc2}): {(err2 or out2).strip()[:400]}")

    # 3. Negative fail-closed audit-verify without PQC seed or public key file
    no_key_env = {
        k: v
        for k, v in prod_env.items()
        if k not in ("COBORDUM_PQC_SIGNING_SEED_B64", "COBORDUM_PQC_PUBLIC_KEY_FILE")
    }
    no_key_env["COBORDUM_ALLOW_INSECURE_DEV_DEFAULTS"] = "0"
    rc_neg, out_neg, err_neg, dur_neg = run_cmd(
        [args.cobordum_bin, "--log-level", "error", "audit-verify"], cwd=root, env=no_key_env
    )
    neg_msg = (err_neg + "\n" + out_neg).lower()
    neg_ok = rc_neg != 0 and ("pqc" in neg_msg or "public" in neg_msg or "seed" in neg_msg)
    metrics["audit_verify_fail_closed_rejected"] = neg_ok
    checks.append(
        {
            "id": "audit_verify_fail_closed_without_pqc_key",
            "status": "PASS" if neg_ok else "FAIL",
            "duration_ms": dur_neg,
            "details": {"exit_code": rc_neg},
        }
    )
    if not neg_ok:
        errors.append(
            f"audit-verify fail-closed check failed (rc={rc_neg}, output={neg_msg.strip()[:250]})"
        )

    # 4. Boot live API server in production mode (ALLOW_INSECURE_DEV_DEFAULTS=0) and probe HTTP + isolated metrics
    api_port, metrics_port = pick_free_ports(2)
    api_base = f"http://127.0.0.1:{api_port}"
    metrics_base = f"http://127.0.0.1:{metrics_port}"
    prod_env["COBORDUM_PUBLIC_URL"] = api_base

    with tempfile.TemporaryDirectory(prefix="cobordum-pg-e2e-") as tmpdir:
        pqc_pubkey_path = Path(tmpdir) / "pqc-pubkeys.json"
        server_log = Path(tmpdir) / "server.log"
        t0 = time.perf_counter()
        with server_log.open("w", encoding="utf-8") as log_fh:
            proc = subprocess.Popen(
                [
                    args.cobordum_bin,
                    "--listen-addr",
                    f"127.0.0.1:{api_port}",
                    "--metrics-addr",
                    f"127.0.0.1:{metrics_port}",
                    "--public-url",
                    api_base,
                    "api",
                ],
                cwd=str(root),
                env=prod_env,
                stdout=log_fh,
                stderr=subprocess.STDOUT,
            )
            try:
                ok_ready, st, body = wait_for_http_ok(f"{api_base}/healthz", timeout_s=30.0)
                metrics["healthz_status"] = st
                http_ok = ok_ready
                if not ok_ready:
                    errors.append(f"API /healthz never became ready (status={st}, body={body[:200]})")
                else:
                    r_st, _, r_body = http_get(f"{api_base}/readyz")
                    r_json = json.loads(r_body) if r_st == 200 else {}
                    metrics["readyz_pqc_signer"] = str(r_json.get("pqc_signer", ""))
                    if r_st != 200 or r_json.get("status") != "ready" or r_json.get("pqc_signer") != "Ed25519+ML-DSA-65":
                        http_ok = False
                        errors.append(f"Unexpected /readyz response: status={r_st} body={r_body[:300]}")

                    oa_st, oa_hdrs, oa_body = http_get(f"{api_base}/api/openapi.yaml")
                    metrics["openapi_bytes"] = len(oa_body.encode("utf-8"))
                    if oa_st != 200 or "yaml" not in oa_hdrs.get("content-type", "") or "openapi:" not in oa_body[:200]:
                        http_ok = False
                        errors.append(f"Unexpected /api/openapi.yaml response: status={oa_st}")

                    pk_st, _, pk_body = http_get(f"{api_base}/api/v1/pqc/public-keys")
                    if pk_st != 200:
                        http_ok = False
                        errors.append(f"Unexpected /api/v1/pqc/public-keys status={pk_st}")
                    else:
                        pqc_pubkey_path.write_text(pk_body, encoding="utf-8")

                    pm_st, _, _ = http_get(f"{api_base}/metrics")
                    metrics["public_metrics_isolated_404"] = pm_st == 404
                    if pm_st != 404:
                        http_ok = False
                        errors.append(f"Public API /metrics returned {pm_st}, expected 404 isolation")

                    im_st, _, im_body = http_get(f"{metrics_base}/metrics")
                    metrics["internal_metrics_lines"] = len(im_body.splitlines())
                    if im_st != 200 or "# HELP" not in im_body or "cobordum_" not in im_body:
                        http_ok = False
                        errors.append(f"Internal /metrics check failed: status={im_st}")
            finally:
                if proc.poll() is None:
                    if hasattr(signal, "SIGTERM"):
                        proc.send_signal(signal.SIGTERM)
                    else:
                        proc.terminate()
                    try:
                        proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=5)

        checks.append(
            {
                "id": "postgres_live_api_and_metrics_isolation",
                "status": "PASS" if http_ok else "FAIL",
                "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "details": {
                    "healthz_status": metrics["healthz_status"],
                    "readyz_pqc_signer": metrics["readyz_pqc_signer"],
                    "public_metrics_isolated_404": metrics["public_metrics_isolated_404"],
                },
            }
        )

        # 5. Read-only audit-verify using exported PQC public key file WITHOUT signing seed in env
        if pqc_pubkey_path.is_file():
            rc_av, out_av, err_av, dur_av = run_cmd(
                [
                    args.cobordum_bin,
                    "--log-level",
                    "error",
                    "audit-verify",
                    "--pqc-public-key-file",
                    str(pqc_pubkey_path),
                ],
                cwd=root,
                env=no_key_env,
            )
            av_valid = False
            if rc_av == 0:
                try:
                    av_json = json.loads(out_av)
                    ver = av_json.get("verification", {})
                    av_valid = bool(ver.get("valid") is True)
                    metrics["audit_entries_verified"] = int(ver.get("entries_checked", ver.get("checked", 0)))
                except json.JSONDecodeError as exc:
                    errors.append(f"Invalid JSON from audit-verify: {exc}")
            else:
                errors.append(f"Read-only audit-verify failed (rc={rc_av}): {(err_av or out_av).strip()[:400]}")
            metrics["audit_verify_valid"] = av_valid
            checks.append(
                {
                    "id": "audit_verify_readonly_pqc_pubkey",
                    "status": "PASS" if av_valid else "FAIL",
                    "duration_ms": dur_av,
                    "details": {"valid": av_valid, "entries_verified": metrics["audit_entries_verified"]},
                }
            )
        else:
            checks.append(
                {
                    "id": "audit_verify_readonly_pqc_pubkey",
                    "status": "FAIL",
                    "duration_ms": 0.0,
                    "details": {"reason": "pqc_pubkeys.json not fetched"},
                }
            )
            errors.append("Skipped read-only audit-verify because /api/v1/pqc/public-keys failed")

    if args.with_pool_tests:
        result, duration, failures = postgres_pools.run()
        metrics["pool_tests"] = result
        checks.append({
            "id": "postgres_pool_tests", "status": "FAIL" if failures else "PASS",
            "duration_ms": duration, "details": {},
        })
        errors.extend(failures)

    envelope = build_suite_envelope(
        suite="postgres-integration",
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
        f"[postgres-integration] status={envelope['status']} "
        f"audit_valid={metrics['audit_verify_valid']} isolated_404={metrics['public_metrics_isolated_404']}"
    )
    return 0 if envelope["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
