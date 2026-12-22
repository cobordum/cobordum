#!/usr/bin/env python3
"""Collect distroless Docker container & GHCR multi-arch E2E evidence."""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parent))
from container_runtime import platform_manifests, runtime_sha256  # noqa: E402
from evidence_lib import (  # noqa: E402
    CONTAINER_PLATFORMS,
    build_suite_envelope,
    container_spdx_identity,
    detect_git_metadata,
    generate_ci_prod_env,
    http_get,
    pick_free_ports,
    repo_root,
    run_cmd,
    sha256_file,
    wait_for_http_ok,
    write_json,
)

DEFAULT_POSTGRES_IMAGE = (
    "postgres:17-alpine@sha256:84962f84a57fd2e6333de040999ad81cb6497e10bbf428579955fec06c5db325"
)


def parse_trivy_json(trivy_path: Path) -> Dict[str, int]:
    data = json.loads(trivy_path.read_text(encoding="utf-8"))
    results = data.get("Results") if isinstance(data, dict) else None
    if not isinstance(results, list) or not results:
        raise ValueError("Trivy report contains no scan results")
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0, "secrets": 0}
    for result in results:
        if not isinstance(result, dict) or not result.get("Target"):
            raise ValueError("Trivy result is missing a target")
        for field in ("Vulnerabilities", "Secrets"):
            entries = result.get(field, [])
            if not isinstance(entries, list) or not all(isinstance(item, dict) for item in entries):
                raise ValueError(f"Trivy field {field} must be an array of objects")
        for vuln in result.get("Vulnerabilities", []):
            sev = str(vuln.get("Severity", "UNKNOWN")).lower()
            if sev in counts:
                counts[sev] += 1
            else:
                counts["unknown"] += 1
        counts["secrets"] += len(result.get("Secrets", []) or [])
    return counts


def missing_shell(rc: int, stderr: str) -> bool:
    # Daemon failures, invalid command lines and permission errors cannot establish absence.
    return rc != 0 and "/bin/sh" in stderr and "no such file or directory" in stderr.lower()


def stop_cleanly(name: str) -> bool:
    # Allow the 30-second serve drain to finish before Docker sends SIGKILL.
    rc, _, _, _ = run_cmd(["docker", "stop", "-t", "35", name])
    if rc != 0:
        return False
    rc, out, _, _ = run_cmd(["docker", "inspect", "--format", "{{json .State}}", name])
    if rc != 0:
        return False
    try:
        state = json.loads(out)
    except json.JSONDecodeError:
        return False
    # A running container can also report an exit code of zero.
    return (
        isinstance(state, dict) and state.get("Status") == "exited"
        and state.get("Running") is False and state.get("OOMKilled") is False
        and type(state.get("ExitCode")) is int and state["ExitCode"] == 0
    )


def parse_uid_from_docker_top(out_top: str) -> int:
    lines = [ln.strip() for ln in out_top.splitlines() if ln.strip()]
    if len(lines) < 2:
        return -1
    headers = [h.upper() for h in lines[0].split()]
    if "UID" not in headers:
        return -1
    uid_idx = headers.index("UID")
    row = lines[1].split()
    if uid_idx >= len(row):
        return -1
    return int(row[uid_idx])


def main() -> int:
    parser = argparse.ArgumentParser(description="Collect Docker distroless & GHCR container evidence")
    parser.add_argument("--output", required=True, help="Path to output container.json")
    parser.add_argument("--suite-name", default="container", help="Evidence suite name (default: container)")
    parser.add_argument("--image", required=True, help="Local image tag or registry reference to verify")
    parser.add_argument("--platforms", default="linux/amd64", help="Comma-separated platforms (e.g. linux/amd64,linux/arm64)")
    parser.add_argument("--postgres-image", default=DEFAULT_POSTGRES_IMAGE)
    parser.add_argument("--expected-oci-source", default="https://github.com/cobordum/cobordum")
    parser.add_argument("--spdx-json", action="append", default=[], metavar="PLATFORM=PATH",
                        help="Syft SPDX file for one published platform manifest. Repeat for each platform")
    parser.add_argument("--trivy-json", default=None, help="Optional Trivy JSON report path")
    parser.add_argument("--ghcr-image", default=None, help="Registry image name (e.g. ghcr.io/cobordum/cobordum)")
    parser.add_argument("--ghcr-digest", default=None, help="Published OCI index digest (sha256:...)")
    parser.add_argument("--ghcr-tags", default="", help="Comma-separated release tags planned for the published image")
    parser.add_argument("--pushed", action="store_true", help="Whether image was pushed to GHCR")
    parser.add_argument("--skip-runtime", action="store_true", help="Only verify Trivy + GHCR multi-arch manifest (when per-arch runtime already passed)")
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
    platforms = [p.strip() for p in args.platforms.split(",") if p.strip()]
    ghcr_tags = [t.strip() for t in args.ghcr_tags.split(",") if t.strip()]

    metrics: Dict[str, Any] = {
        "image": args.image,
        "platforms": platforms,
        "image_id": "",
        "size_bytes": 0,
        "config_user": "",
        "non_root_uid": -1,
        "distroless_no_shell": False,
        "cobordum_version": "",
        "daemon_version": "",
        "public_metrics_isolated_404": False,
        "audit_verify_fail_closed_rejected": False,
        "audit_verify_valid": False,
        "graceful_sigterm_exit_zero": False,
        "trivy": None,
        "ghcr": {
            "pushed": bool(args.pushed),
            "image": args.ghcr_image or "",
            "digest": args.ghcr_digest or "",
            "tags": ghcr_tags,
            "verified_platforms": [],
            "platform_digests": {},
        },
    }

    if not args.skip_runtime:
        # 1. Inspect image metadata & non-root config
        rc_ins, out_ins, err_ins, dur_ins = run_cmd(["docker", "image", "inspect", args.image])
        meta_ok = False
        if rc_ins == 0:
            try:
                inspected = json.loads(out_ins)[0]
                cfg = inspected.get("Config", {}) or {}
                metrics["image_id"] = str(inspected.get("Id", ""))
                metrics["runtime_sha256"] = runtime_sha256(inspected)
                metrics["size_bytes"] = int(inspected.get("Size", 0))
                metrics["config_user"] = str(cfg.get("User", ""))
                metrics["runtime_platform"] = f"{inspected.get('Os')}/{inspected.get('Architecture')}"
                exposed = set((cfg.get("ExposedPorts", {}) or {}).keys())
                labels = cfg.get("Labels", {}) or {}
                src_label = str(labels.get("org.opencontainers.image.source", ""))
                meta_ok = (
                    metrics["config_user"] == "65532:65532"
                    and platforms == [metrics["runtime_platform"]]
                    and "8000/tcp" in exposed
                    and "9090/tcp" in exposed
                    and src_label == args.expected_oci_source
                )
                if not meta_ok:
                    errors.append(
                        f"Image metadata check failed: user={metrics['config_user']!r}, "
                        f"platform={metrics['runtime_platform']!r} (expected {platforms}), "
                        f"exposed={sorted(exposed)}, source_label={src_label!r} (expected {args.expected_oci_source!r})"
                    )
            except Exception as exc:
                errors.append(f"Failed parsing docker image inspect output: {exc}")
        else:
            errors.append(f"docker image inspect failed: {(err_ins or out_ins).strip()[:300]}")
        checks.append(
            {
                "id": "image_metadata_and_oci_labels",
                "status": "PASS" if meta_ok else "FAIL",
                "duration_ms": dur_ins,
                "details": {"config_user": metrics["config_user"], "size_bytes": metrics["size_bytes"]},
            }
        )

        # 2. Verify distroless has no /bin/sh
        rc_sh, _, err_sh, dur_sh = run_cmd(["docker", "run", "--rm", "--entrypoint", "/bin/sh", args.image, "-c", "true"])
        metrics["distroless_no_shell"] = missing_shell(rc_sh, err_sh)
        checks.append(
            {
                "id": "distroless_no_shell",
                "status": "PASS" if metrics["distroless_no_shell"] else "FAIL",
                "duration_ms": dur_sh,
                "details": {"shell_exec_exit_code": rc_sh},
            }
        )
        if not metrics["distroless_no_shell"]:
            errors.append(f"Could not verify absence of /bin/sh (exit {rc_sh}): {err_sh[:300]}")

        # 3. Verify binaries inside container (--read-only --cap-drop=ALL)
        t0 = time.perf_counter()
        rc_cv, out_cv, err_cv, _ = run_cmd(
            ["docker", "run", "--rm", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true", args.image, "--version"]
        )
        rc_dv, out_dv, err_dv, _ = run_cmd(
            [
                "docker",
                "run",
                "--rm",
                "--read-only",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges:true",
                "--entrypoint",
                "/usr/local/bin/cobordum-daemon",
                args.image,
                "--version",
            ]
        )
        metrics["cobordum_version"] = out_cv.strip()
        metrics["daemon_version"] = out_dv.strip()
        bins_ok = (
            rc_cv == 0
            and bool(re.match(r"^cobordum \d+\.\d+\.\d+", metrics["cobordum_version"]))
            and rc_dv == 0
            and bool(re.match(r"^cobordum-daemon \d+\.\d+\.\d+", metrics["daemon_version"]))
        )
        checks.append(
            {
                "id": "container_binaries_version",
                "status": "PASS" if bins_ok else "FAIL",
                "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "details": {"cobordum": metrics["cobordum_version"], "daemon": metrics["daemon_version"]},
            }
        )
        if not bins_ok:
            errors.append(f"Container binary version checks failed: cv=({rc_cv},{err_cv}) dv=({rc_dv},{err_dv})")

        # 4. Validate example manifest inside container with --read-only
        rc_val, out_val, err_val, dur_val = run_cmd(
            [
                "docker",
                "run",
                "--rm",
                "--read-only",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges:true",
                "-v",
                f"{root / 'examples' / 'agent-assistant.yaml'}:/tmp/agent.yaml:ro",
                args.image,
                "validate",
                "--json",
                "/tmp/agent.yaml",
            ]
        )
        val_ok = False
        if rc_val == 0:
            try:
                val_json = json.loads(out_val)
                val_ok = val_json.get("valid") is True and val_json.get("kind") == "agent"
            except json.JSONDecodeError:
                val_ok = False
        checks.append(
            {
                "id": "container_validate_manifest_ro",
                "status": "PASS" if val_ok else "FAIL",
                "duration_ms": dur_val,
                "details": {"exit_code": rc_val},
            }
        )
        if not val_ok:
            errors.append(f"Container validate failed: rc={rc_val} {(err_val or out_val).strip()[:300]}")

        # 5. Live Postgres 17 E2E + live UID 65532 verification + metrics isolation + read-only audit-verify + SIGTERM
        suffix = secrets.token_hex(4)
        net_name = f"cobordum-ci-net-{suffix}"
        pg_name = f"cobordum-ci-pg-{suffix}"
        app_name = f"cobordum-ci-app-{suffix}"
        api_port, metrics_port = pick_free_ports(2)
        pg_password = secrets.token_hex(16)
        db_url = f"postgres://cobordum:{pg_password}@{pg_name}:5432/cobordum?sslmode=disable"
        prod_env, _ = generate_ci_prod_env({})
        docker_secret_env = dict(os.environ)
        docker_secret_env.update(prod_env)
        docker_secret_env["POSTGRES_PASSWORD"] = pg_password
        docker_secret_env["COBORDUM_DATABASE_URL"] = db_url
        docker_secret_env["COBORDUM_PUBLIC_URL"] = f"http://127.0.0.1:{api_port}"

        e2e_t0 = time.perf_counter()
        e2e_ok = True
        with tempfile.TemporaryDirectory(prefix="cobordum-docker-e2e-") as tmpdir:
            pqc_pubkey_path = Path(tmpdir) / "pqc-pubkeys.json"
            try:
                rc_n, _, err_n, _ = run_cmd(["docker", "network", "create", net_name])
                if rc_n != 0:
                    raise RuntimeError(f"docker network create failed: {err_n}")

                # Pass POSTGRES_PASSWORD via env (-e KEY without =VALUE so secret stays out of argv)
                rc_pg, _, err_pg, _ = run_cmd(
                    [
                        "docker",
                        "run",
                        "-d",
                        "--name",
                        pg_name,
                        "--network",
                        net_name,
                        "-e",
                        "POSTGRES_USER=cobordum",
                        "-e",
                        "POSTGRES_PASSWORD",
                        "-e",
                        "POSTGRES_DB=cobordum",
                        args.postgres_image,
                    ],
                    env=docker_secret_env,
                )
                if rc_pg != 0:
                    raise RuntimeError(f"Failed starting postgres container: {err_pg}")

                pg_ready = False
                for _ in range(40):
                    rc_r, _, _, _ = run_cmd(["docker", "exec", pg_name, "pg_isready", "-U", "cobordum", "-d", "cobordum"])
                    if rc_r == 0:
                        pg_ready = True
                        break
                    time.sleep(0.5)
                if not pg_ready:
                    raise RuntimeError("Postgres container did not become ready in time")

                # Migrate (idempotent check: run twice)
                for attempt in (1, 2):
                    rc_m, out_m, err_m, _ = run_cmd(
                        [
                            "docker",
                            "run",
                            "--rm",
                            "--network",
                            net_name,
                            "--read-only",
                            "--cap-drop=ALL",
                            "--security-opt=no-new-privileges:true",
                            "-e",
                            "COBORDUM_DATABASE_URL",
                            args.image,
                            "migrate",
                        ],
                        env=docker_secret_env,
                    )
                    if rc_m != 0:
                        raise RuntimeError(f"Container migrate #{attempt} failed: {(err_m or out_m)[:300]}")

                # Start production-hardened container with secrets passed via -e KEY (no =VALUE in argv)
                run_args = [
                    "docker",
                    "run",
                    "-d",
                    "--name",
                    app_name,
                    "--network",
                    net_name,
                    "--read-only",
                    "--cap-drop=ALL",
                    "--security-opt=no-new-privileges:true",
                    "-p",
                    f"127.0.0.1:{api_port}:8000",
                    "-p",
                    f"127.0.0.1:{metrics_port}:9090",
                    "-e",
                    "COBORDUM_DATABASE_URL",
                    "-e",
                    "COBORDUM_PUBLIC_URL",
                ]
                for k in sorted(prod_env.keys()):
                    run_args.extend(["-e", k])
                run_args.extend([args.image, "serve"])
                rc_app, _, err_app, _ = run_cmd(run_args, env=docker_secret_env)
                if rc_app != 0:
                    raise RuntimeError(f"Failed starting cobordum container: {err_app}")

                api_base = f"http://127.0.0.1:{api_port}"
                metrics_base = f"http://127.0.0.1:{metrics_port}"
                ready, st, body = wait_for_http_ok(f"{api_base}/healthz", timeout_s=30.0)
                if not ready:
                    _, logs_out, logs_err, _ = run_cmd(["docker", "logs", app_name])
                    raise RuntimeError(f"Container /healthz failed ({st}): {body[:150]} logs={(logs_out + logs_err)[-400:]}")

                # Live non-root UID check via `docker top -eo pid,uid,gid,comm` (required PID column on Linux Docker!)
                rc_top, out_top, err_top, _ = run_cmd(["docker", "top", app_name, "-eo", "pid,uid,gid,comm"])
                if rc_top == 0:
                    metrics["non_root_uid"] = parse_uid_from_docker_top(out_top)
                if metrics["non_root_uid"] != 65532:
                    e2e_ok = False
                    errors.append(f"Live container UID expected 65532, got {metrics['non_root_uid']} (top={out_top!r} {err_top})")

                # HTTP /readyz, /api/openapi.yaml, /api/v1/pqc/public-keys, :8000/metrics==404, :9090/metrics==200
                r_st, _, r_body = http_get(f"{api_base}/readyz")
                r_json = json.loads(r_body) if r_st == 200 else {}
                if r_st != 200 or r_json.get("status") != "ready" or r_json.get("pqc_signer") != "Ed25519+ML-DSA-65":
                    e2e_ok = False
                    errors.append(f"Container /readyz failed: status={r_st} body={r_body[:300]}")

                oa_st, _, oa_body = http_get(f"{api_base}/api/openapi.yaml")
                if oa_st != 200 or "openapi:" not in oa_body[:200]:
                    e2e_ok = False
                    errors.append(f"Container /api/openapi.yaml failed: status={oa_st}")

                pk_st, _, pk_body = http_get(f"{api_base}/api/v1/pqc/public-keys")
                if pk_st != 200:
                    e2e_ok = False
                    errors.append(f"Container /api/v1/pqc/public-keys failed: status={pk_st}")
                else:
                    pqc_pubkey_path.write_text(pk_body, encoding="utf-8")

                pm_st, _, _ = http_get(f"{api_base}/metrics")
                metrics["public_metrics_isolated_404"] = pm_st == 404
                if pm_st != 404:
                    e2e_ok = False
                    errors.append(f"Container public :8000/metrics returned {pm_st}, expected 404")

                im_st, _, im_body = http_get(f"{metrics_base}/metrics")
                if im_st != 200 or "# HELP" not in im_body or "cobordum_" not in im_body:
                    e2e_ok = False
                    errors.append(f"Container internal :9090/metrics failed: status={im_st}")

                metrics["graceful_sigterm_exit_zero"] = stop_cleanly(app_name)
                if not metrics["graceful_sigterm_exit_zero"]:
                    e2e_ok = False
                    errors.append("Could not verify clean container shutdown after SIGTERM")

                # Negative fail-closed audit-verify without PQC key
                rc_neg, out_neg, err_neg, _ = run_cmd(
                    [
                        "docker",
                        "run",
                        "--rm",
                        "--network",
                        net_name,
                        "--read-only",
                        "-e",
                        "COBORDUM_DATABASE_URL",
                        "-e",
                        "COBORDUM_ALLOW_INSECURE_DEV_DEFAULTS=0",
                        args.image,
                        "--log-level",
                        "error",
                        "audit-verify",
                    ],
                    env=docker_secret_env,
                )
                neg_msg = (err_neg + "\n" + out_neg).lower()
                neg_ok = rc_neg != 0 and ("pqc" in neg_msg or "public" in neg_msg or "seed" in neg_msg)
                metrics["audit_verify_fail_closed_rejected"] = neg_ok
                if not neg_ok:
                    e2e_ok = False
                    errors.append(
                        f"Container fail-closed audit-verify check failed (rc={rc_neg}, out={neg_msg.strip()[:200]})"
                    )

                # Positive read-only audit-verify with mounted public key file (no signing seed)
                if pqc_pubkey_path.is_file():
                    os.chmod(pqc_pubkey_path, 0o644)
                    rc_av, out_av, err_av, _ = run_cmd(
                        [
                            "docker",
                            "run",
                            "--rm",
                            "--network",
                            net_name,
                            "--read-only",
                            "-v",
                            f"{pqc_pubkey_path}:/tmp/pqc-pubkeys.json:ro",
                            "-e",
                            "COBORDUM_DATABASE_URL",
                            "-e",
                            "COBORDUM_ALLOW_INSECURE_DEV_DEFAULTS=0",
                            args.image,
                            "--log-level",
                            "error",
                            "audit-verify",
                            "--pqc-public-key-file",
                            "/tmp/pqc-pubkeys.json",
                        ],
                        env=docker_secret_env,
                    )
                    if rc_av == 0:
                        try:
                            av_json = json.loads(out_av)
                            metrics["audit_verify_valid"] = bool(av_json.get("verification", {}).get("valid") is True)
                        except json.JSONDecodeError as exc:
                            errors.append(f"Invalid JSON from container audit-verify: {exc}")
                    if not metrics["audit_verify_valid"]:
                        e2e_ok = False
                        errors.append(f"Container read-only audit-verify failed: rc={rc_av} {(err_av or out_av)[:300]}")
            except Exception as exc:
                e2e_ok = False
                errors.append(f"Container Postgres E2E failed: {exc}")
            finally:
                run_cmd(["docker", "rm", "-f", app_name])
                run_cmd(["docker", "rm", "-f", pg_name])
                run_cmd(["docker", "network", "rm", net_name])

        checks.append(
            {
                "id": "container_postgres_e2e_and_nonroot",
                "status": "PASS" if e2e_ok else "FAIL",
                "duration_ms": round((time.perf_counter() - e2e_t0) * 1000.0, 2),
                "details": {
                    "non_root_uid": metrics["non_root_uid"],
                    "public_metrics_isolated_404": metrics["public_metrics_isolated_404"],
                    "audit_verify_valid": metrics["audit_verify_valid"],
                    "graceful_sigterm_exit_zero": metrics["graceful_sigterm_exit_zero"],
                },
            }
        )

    # 6. Trivy report parsing (enforces CRITICAL == 0, HIGH == 0, secrets == 0)
    if args.trivy_json:
        trivy_path = Path(args.trivy_json)
        t0 = time.perf_counter()
        try:
            counts = parse_trivy_json(trivy_path)
        except (OSError, ValueError) as exc:
            errors.append(f"Invalid Trivy JSON file {trivy_path}: {exc}")
            checks.append({"id": "trivy_scan", "status": "FAIL", "duration_ms": 0.0, "details": {}})
        else:
            t_sha = sha256_file(trivy_path)
            metrics["trivy"] = {**counts, "report_sha256": t_sha}
            artifacts.append(
                {
                    "name": trivy_path.name,
                    "path": trivy_path.name,
                    "sha256": t_sha,
                    "size_bytes": trivy_path.stat().st_size,
                }
            )
            trivy_ok = counts["critical"] == 0 and counts["high"] == 0 and counts["secrets"] == 0
            if not trivy_ok:
                errors.append(
                    f"Trivy failed container policy: critical={counts['critical']}, "
                    f"high={counts['high']}, secrets={counts['secrets']}"
                )
            checks.append(
                {
                    "id": "trivy_scan",
                    "status": "PASS" if trivy_ok else "FAIL",
                    "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                    "details": counts,
                }
            )

    # 7. GHCR multi-arch manifest verification
    if args.pushed:
        t0 = time.perf_counter()
        ghcr_ok = False
        digest = (args.ghcr_digest or "").strip()
        image_ref = f"{args.ghcr_image}@{digest}" if args.ghcr_image and digest else ""
        verified_plats: List[str] = []
        if not digest.startswith("sha256:") or not args.ghcr_image:
            errors.append("GHCR pushed=true requires --ghcr-image and --ghcr-digest sha256:...")
        else:
            rc_mt, out_mt, err_mt, _ = run_cmd(["docker", "buildx", "imagetools", "inspect", "--raw", image_ref])
            if rc_mt != 0:
                errors.append(f"imagetools inspect failed for {image_ref}: {(err_mt or out_mt)[:300]}")
            else:
                try:
                    manifests = platform_manifests(json.loads(out_mt))
                    metrics["ghcr"]["platform_digests"] = manifests
                    verified_plats = sorted(manifests)
                    metrics["ghcr"]["verified_platforms"] = verified_plats
                    missing_plats = [p for p in platforms if p not in verified_plats]
                    ghcr_ok = len(missing_plats) == 0 and len(ghcr_tags) > 0
                    if missing_plats:
                        errors.append(f"GHCR OCI index missing required platforms: {missing_plats} (found {verified_plats})")
                    if not ghcr_tags:
                        errors.append("GHCR pushed=true requires non-empty --ghcr-tags")
                except Exception as exc:
                    errors.append(f"Failed parsing OCI index JSON from GHCR: {exc}")
        checks.append(
            {
                "id": "ghcr_multiarch_publish",
                "status": "PASS" if ghcr_ok else "FAIL",
                "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "details": {
                    "digest": digest,
                    "tags": ghcr_tags,
                    "verified_platforms": verified_plats,
                },
            }
        )

        t0 = time.perf_counter()
        try:
            pairs = [entry.partition("=")[::2] for entry in args.spdx_json]
            if sorted(name for name, _ in pairs) != sorted(CONTAINER_PLATFORMS):
                raise ValueError("published image requires one --spdx-json for each platform")
            metrics["spdx"] = {name: container_spdx_identity(Path(path), metrics, name) for name, path in pairs}
        except (OSError, ValueError, TypeError, KeyError) as exc:
            errors.append(f"Invalid container SPDX: {exc}")
        checks.append({
            "id": "container_spdx",
            "status": "PASS" if "spdx" in metrics else "FAIL",
            "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "details": {"image": args.image},
        })

    envelope = build_suite_envelope(
        suite=args.suite_name,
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
        f"[{args.suite_name}] status={envelope['status']} uid={metrics['non_root_uid']} "
        f"pushed={metrics['ghcr']['pushed']} platforms={metrics['ghcr']['verified_platforms']}"
    )
    return 0 if envelope["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
