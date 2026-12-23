#!/usr/bin/env python3
"""Collect cross-OS compiled binary smoke evidence (Linux/macOS/Windows, gnu/musl)."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from evidence_lib import (  # noqa: E402
    EXPECTED_EXAMPLES,
    UNEXECUTED_TARGETS,
    build_suite_envelope,
    check_macos_arm64_binary,
    detect_git_metadata,
    generate_ci_prod_env,
    http_get,
    is_safe_relative_path,
    is_static_elf_binary,
    pick_free_ports,
    repo_root,
    run_cmd,
    sha256_file,
    wait_for_http_ok,
    write_json,
)


def extract_archive(archive: Path, dest: Path) -> None:
    """Safely extract regular files from .tar.gz or .zip archives, rejecting symlinks, hardlinks, and traversal."""
    dest_resolved = dest.resolve()
    if archive.name.endswith(".zip"):
        with zipfile.ZipFile(archive, "r") as zf:
            for member in zf.infolist():
                unix_mode = member.external_attr >> 16
                if stat.S_ISLNK(unix_mode):
                    raise ValueError(f"Refusing symlink entry in zip archive: {member.filename!r}")
                if "\\" in member.filename:
                    raise ValueError(f"Refusing backslash path in zip archive: {member.filename!r}")
                target = is_safe_relative_path(dest_resolved, member.filename)
                if target is None:
                    raise ValueError(f"Refusing unsafe zip member path: {member.filename!r}")
                if member.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(member, "r") as src_fh, target.open("wb") as dst_fh:
                    shutil.copyfileobj(src_fh, dst_fh)
                if unix_mode & 0o111:
                    target.chmod(0o755)
    else:
        with tarfile.open(archive, "r:gz") as tf:
            for member in tf.getmembers():
                if member.issym() or member.islnk() or not (member.isfile() or member.isdir()):
                    raise ValueError(f"Refusing non-regular tar entry: {member.name!r} (type={member.type!r})")
                target = is_safe_relative_path(dest_resolved, member.name)
                if target is None:
                    raise ValueError(f"Refusing unsafe tar member path: {member.name!r}")
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                extracted = tf.extractfile(member)
                if extracted is None:
                    raise ValueError(f"Failed reading regular tar member: {member.name!r}")
                with extracted, target.open("wb") as dst_fh:
                    shutil.copyfileobj(extracted, dst_fh)
                # Strip setuid/setgid/sticky bits; preserve executable bit when set
                safe_mode = (member.mode & 0o755) | 0o644
                target.chmod(safe_mode)


def sqlite_url_for_path(db_path: Path) -> str:
    """Emit sqlx-compatible sqlite:// URI (2 slashes on Windows drive letters, 3 on POSIX root)."""
    posix_path = db_path.resolve().as_posix()
    return f"sqlite://{posix_path}?mode=rwc"


def smoke_daemon_installer(script: str, daemon_bin: Path, work: Path, api_url: str) -> None:
    """Run the served POSIX installer on a local fixture, without starting the daemon."""
    host = os.uname()
    arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}[host.machine]
    asset = f"cobordum-daemon-{host.sysname.lower()}-{arch}"
    release, install, state, temp = (work / name for name in ("release", "new/bin", "state", "tmp"))
    # The installer creates its target, which a new Mac does not have.
    for path in (release, temp):
        path.mkdir()
    installer = work / "installer.sh"
    installer.write_text(script, encoding="utf-8")
    digest = sha256_file(daemon_bin)
    shutil.copyfile(daemon_bin, release / asset)
    checksum = release / f"{asset}.sha256"
    installed = install / "cobordum-daemon"
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(work),
        "TMPDIR": str(temp),
        "COBORDUM_RELEASE_BASE_URL": release.as_uri(),
        "COBORDUM_INSTALL_DIR": str(install),
        "COBORDUM_DAEMON_STATE_DIR": str(state),
        "COBORDUM_MACHINE_TOKEN": "cbdm_ci_smoke_token",
    }
    cmd = ["sh", str(installer), "--no-start"]
    checksum.write_text(f"{'0' * 64}  {asset}\n", encoding="utf-8")
    rc, _, err, _ = run_cmd(cmd, cwd=work, env=env, timeout=30)
    if rc == 0 or "Checksum verification failed" not in err or installed.exists():
        raise ValueError(f"Bad checksum was not rejected before installation (exit {rc})")
    checksum.write_text(f"{digest}  {asset}\n", encoding="utf-8")
    rc, _, err, _ = run_cmd(cmd, cwd=work, env=env, timeout=30)
    if rc != 0:
        raise ValueError(f"Installer failed (exit {rc}): {err.strip()[:300]}")
    cfg = json.loads((state / "config.json").read_text(encoding="utf-8"))
    if sha256_file(installed) != digest or cfg["api_url"] != api_url or any(temp.iterdir()):
        raise ValueError("Installer binary, configured API URL or cleanup did not match expectations")


def check_unexecuted_binary(binary: Path) -> Tuple[bool, str]:
    """Check a macOS arm64 binary, signature included, on a Mac that cannot run it."""
    ok, reason = check_macos_arm64_binary(binary)
    if not ok:
        return False, reason
    try:
        rc, _, err, _ = run_cmd(["/usr/bin/codesign", "--verify", "--strict", str(binary)], timeout=60)
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"codesign could not check the signature: {exc}"
    return (True, f"{reason}, valid signature") if rc == 0 else (False, f"invalid signature: {err.strip()[:200]}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Collect multi-OS binary smoke & digest evidence")
    parser.add_argument("--output", required=True, help="Path to output binary-<target>.json")
    parser.add_argument("--target", required=True, help="Rust target triple (e.g. x86_64-unknown-linux-gnu)")
    parser.add_argument("--archive", default=None, help="Optional packaged .tar.gz or .zip archive to extract and test")
    parser.add_argument("--cobordum-bin", default=None, help="Path to cobordum binary (when --archive omitted)")
    parser.add_argument("--daemon-bin", default=None, help="Path to cobordum-daemon binary (when --archive omitted)")
    parser.add_argument(
        "--not-run", action="store_true",
        help=f"Check the binaries without running them (only for {', '.join(UNEXECUTED_TARGETS)})",
    )
    parser.add_argument("--git-sha", default=None)
    parser.add_argument("--git-ref", default=None)
    parser.add_argument("--workflow-run-id", default=os.environ.get("GITHUB_RUN_ID", "local"))
    args = parser.parse_args()
    if args.not_run and args.target not in UNEXECUTED_TARGETS:
        parser.error(f"--not-run is not allowed for {args.target}")

    root = repo_root()
    git_sha, git_ref = detect_git_metadata(root, args.git_sha, args.git_ref)
    suite_t0 = time.perf_counter()

    checks: List[Dict[str, Any]] = []
    errors: List[str] = []
    artifacts: List[Dict[str, Any]] = []
    ext = ".exe" if "windows" in args.target else ""

    metrics: Dict[str, Any] = {
        "target": args.target,
        "executed": not args.not_run,
        "cobordum_sha256": "",
        "cobordum_size_bytes": 0,
        "cobordum_version": "",
        "daemon_sha256": "",
        "daemon_size_bytes": 0,
        "daemon_version": "",
        "archive_sha256": "",
        "archive_size_bytes": 0,
        "static_musl_verified": None,
        "http_checks_passed": False,
        "public_metrics_isolated_404": False,
        "audit_verify_valid": False,
        "daemon_lifecycle_verified": False,
    }

    with tempfile.TemporaryDirectory(prefix="cobordum-bin-smoke-") as tmpdir:
        tmp_path = Path(tmpdir)
        cobordum_bin: Optional[Path] = None
        daemon_bin: Optional[Path] = None

        if args.archive:
            arc_path = Path(args.archive).resolve()
            t0 = time.perf_counter()
            if not arc_path.is_file():
                errors.append(f"Archive not found: {arc_path}")
                checks.append({"id": "archive_extract", "status": "FAIL", "duration_ms": 0.0, "details": {}})
            else:
                metrics["archive_sha256"] = sha256_file(arc_path)
                metrics["archive_size_bytes"] = arc_path.stat().st_size
                artifacts.append(
                    {
                        "name": arc_path.name,
                        "path": arc_path.name,
                        "sha256": metrics["archive_sha256"],
                        "size_bytes": metrics["archive_size_bytes"],
                    }
                )
                extract_dir = tmp_path / "extracted"
                extract_dir.mkdir()
                ok = False
                try:
                    extract_archive(arc_path, extract_dir)
                    cobordum_bin = extract_dir / f"cobordum{ext}"
                    daemon_bin = extract_dir / f"cobordum-daemon{ext}"
                    ok = cobordum_bin.is_file() and daemon_bin.is_file()
                    if not ok:
                        errors.append(f"Extracted archive missing cobordum{ext} or cobordum-daemon{ext}")
                except Exception as exc:
                    errors.append(f"Archive extraction rejected: {exc}")
                checks.append(
                    {
                        "id": "archive_extract",
                        "status": "PASS" if ok else "FAIL",
                        "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                        "details": {"archive": arc_path.name},
                    }
                )
        else:
            if args.cobordum_bin:
                cobordum_bin = Path(args.cobordum_bin).resolve()
            if args.daemon_bin:
                daemon_bin = Path(args.daemon_bin).resolve()

        # 1. Binary digests & sizes
        t0 = time.perf_counter()
        bins_ok = bool(cobordum_bin and cobordum_bin.is_file() and daemon_bin and daemon_bin.is_file())
        if bins_ok and cobordum_bin and daemon_bin:
            metrics["cobordum_sha256"] = sha256_file(cobordum_bin)
            metrics["cobordum_size_bytes"] = cobordum_bin.stat().st_size
            metrics["daemon_sha256"] = sha256_file(daemon_bin)
            metrics["daemon_size_bytes"] = daemon_bin.stat().st_size
            artifacts.append(
                {
                    "name": f"cobordum-{args.target}{ext}",
                    "path": cobordum_bin.name,
                    "sha256": metrics["cobordum_sha256"],
                    "size_bytes": metrics["cobordum_size_bytes"],
                }
            )
            artifacts.append(
                {
                    "name": f"cobordum-daemon-{args.target}{ext}",
                    "path": daemon_bin.name,
                    "sha256": metrics["daemon_sha256"],
                    "size_bytes": metrics["daemon_size_bytes"],
                }
            )
            if metrics["cobordum_size_bytes"] <= 0 or metrics["daemon_size_bytes"] <= 0:
                bins_ok = False
                errors.append("Binary size is 0 bytes")
        else:
            errors.append(f"Missing binaries: cobordum={cobordum_bin}, daemon={daemon_bin}")

        checks.append(
            {
                "id": "binary_digests",
                "status": "PASS" if bins_ok else "FAIL",
                "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "details": {
                    "cobordum_size_bytes": metrics["cobordum_size_bytes"],
                    "daemon_size_bytes": metrics["daemon_size_bytes"],
                },
            }
        )

        if bins_ok and cobordum_bin and daemon_bin and args.not_run:
            t0 = time.perf_counter()
            results = {"cli": check_unexecuted_binary(cobordum_bin), "daemon": check_unexecuted_binary(daemon_bin)}
            static_ok = all(ok for ok, _ in results.values())
            checks.append(
                {
                    "id": "macos_arm64_static",
                    "status": "PASS" if static_ok else "FAIL",
                    "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                    "details": {name: reason for name, (_, reason) in results.items()},
                }
            )
            errors.extend(f"{name} static check failed: {reason}" for name, (ok, reason) in results.items() if not ok)
        elif bins_ok and cobordum_bin and daemon_bin:
            # 1b. Fail-closed static ELF verification for *-musl targets (authoritative ELF PT_INTERP + DT_NEEDED check)
            if args.target.endswith("-musl"):
                t0 = time.perf_counter()
                cli_static, cli_reason = is_static_elf_binary(cobordum_bin)
                daemon_static, daemon_reason = is_static_elf_binary(daemon_bin)
                is_static = cli_static and daemon_static
                metrics["static_musl_verified"] = is_static
                checks.append(
                    {
                        "id": "static_musl_linkage",
                        "status": "PASS" if is_static else "FAIL",
                        "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                        "details": {"cli": cli_reason, "daemon": daemon_reason},
                    }
                )
                if not is_static:
                    errors.append(
                        f"musl static check failed: cli=({cli_static},{cli_reason}) "
                        f"daemon=({daemon_static},{daemon_reason})"
                    )

            # 2. --version and --help checks
            t0 = time.perf_counter()
            rc_cv, out_cv, err_cv, _ = run_cmd([str(cobordum_bin), "--version"])
            rc_ch, out_ch, _, _ = run_cmd([str(cobordum_bin), "--help"])
            rc_dv, out_dv, err_dv, _ = run_cmd([str(daemon_bin), "--version"])
            metrics["cobordum_version"] = out_cv.strip()
            metrics["daemon_version"] = out_dv.strip()
            ver_ok = (
                rc_cv == 0
                and bool(re.match(r"^cobordum \d+\.\d+\.\d+", metrics["cobordum_version"]))
                and rc_ch == 0
                and all(sub in out_ch for sub in ("serve", "migrate", "audit-verify", "validate"))
                and rc_dv == 0
                and bool(re.match(r"^cobordum-daemon \d+\.\d+\.\d+", metrics["daemon_version"]))
            )
            checks.append(
                {
                    "id": "cli_version_help",
                    "status": "PASS" if ver_ok else "FAIL",
                    "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                    "details": {
                        "cobordum_version": metrics["cobordum_version"],
                        "daemon_version": metrics["daemon_version"],
                    },
                }
            )
            if not ver_ok:
                errors.append(
                    f"Version/help check failed: cv=({rc_cv},{metrics['cobordum_version']!r}) "
                    f"dv=({rc_dv},{metrics['daemon_version']!r}) ch={rc_ch} {err_cv} {err_dv}"
                )

            # 3. Validate example YAML manifests
            t0 = time.perf_counter()
            val_ok = True
            for rel, kind in EXPECTED_EXAMPLES.items():
                rc_v, out_v, err_v, _ = run_cmd([str(cobordum_bin), "validate", "--json", str(root / rel)], cwd=root)
                if rc_v != 0:
                    val_ok = False
                    errors.append(f"validate failed on {rel}: {(err_v or out_v).strip()[:300]}")
                    continue
                try:
                    parsed = json.loads(out_v)
                    if parsed.get("valid") is not True or parsed.get("kind") != kind:
                        val_ok = False
                        errors.append(f"validate mismatch on {rel}: {parsed}")
                except json.JSONDecodeError as exc:
                    val_ok = False
                    errors.append(f"Invalid JSON from validate on {rel}: {exc}")
            checks.append(
                {
                    "id": "validate_examples",
                    "status": "PASS" if val_ok else "FAIL",
                    "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                    "details": {"examples_checked": len(EXPECTED_EXAMPLES)},
                }
            )

            # 4. Ephemeral SQLite migrate + live serve HTTP/metrics isolation + read-only PQC audit-verify
            db_path = tmp_path / "smoke.db"
            db_url = sqlite_url_for_path(db_path)
            prod_env, _ = generate_ci_prod_env()
            prod_env["COBORDUM_DATABASE_URL"] = db_url

            rc_mig, out_mig, err_mig, dur_mig = run_cmd([str(cobordum_bin), "migrate"], cwd=root, env=prod_env)
            checks.append(
                {
                    "id": "sqlite_migrate",
                    "status": "PASS" if rc_mig == 0 else "FAIL",
                    "duration_ms": dur_mig,
                    "details": {"exit_code": rc_mig},
                }
            )
            if rc_mig != 0:
                errors.append(f"SQLite migrate failed: {(err_mig or out_mig).strip()[:400]}")

            api_port, metrics_port = pick_free_ports(2)
            api_base = f"http://127.0.0.1:{api_port}"
            metrics_base = f"http://127.0.0.1:{metrics_port}"
            prod_env["COBORDUM_PUBLIC_URL"] = api_base
            pqc_pubkey_path = tmp_path / "pqc-pubkeys.json"
            server_log = tmp_path / "serve.log"

            t0 = time.perf_counter()
            http_ok = False
            with server_log.open("w", encoding="utf-8") as log_fh:
                proc = subprocess.Popen(
                    [
                        str(cobordum_bin),
                        "--listen-addr",
                        f"127.0.0.1:{api_port}",
                        "--metrics-addr",
                        f"127.0.0.1:{metrics_port}",
                        "--public-url",
                        api_base,
                        "serve",
                    ],
                    cwd=str(root),
                    env=prod_env,
                    stdout=log_fh,
                    stderr=subprocess.STDOUT,
                )
                try:
                    ready, st, body = wait_for_http_ok(f"{api_base}/healthz", timeout_s=30.0)
                    http_ok = ready
                    if not ready:
                        errors.append(f"serve /healthz failed: status={st} body={body[:200]}")
                    else:
                        r_st, _, r_body = http_get(f"{api_base}/readyz")
                        r_json = json.loads(r_body) if r_st == 200 else {}
                        if r_st != 200 or r_json.get("status") != "ready" or r_json.get("pqc_signer") != "Ed25519+ML-DSA-65":
                            http_ok = False
                            errors.append(f"serve /readyz mismatch: status={r_st} body={r_body[:300]}")

                        oa_st, _, oa_body = http_get(f"{api_base}/api/openapi.yaml")
                        if oa_st != 200 or "openapi:" not in oa_body[:200]:
                            http_ok = False
                            errors.append(f"serve /api/openapi.yaml failed: status={oa_st}")

                        pk_st, _, pk_body = http_get(f"{api_base}/api/v1/pqc/public-keys")
                        if pk_st != 200:
                            http_ok = False
                            errors.append(f"serve /api/v1/pqc/public-keys failed: status={pk_st}")
                        else:
                            pqc_pubkey_path.write_text(pk_body, encoding="utf-8")

                        pm_st, _, _ = http_get(f"{api_base}/metrics")
                        metrics["public_metrics_isolated_404"] = pm_st == 404
                        if pm_st != 404:
                            http_ok = False
                            errors.append(f"Public /metrics returned {pm_st}, expected 404")

                        im_st, _, im_body = http_get(f"{metrics_base}/metrics")
                        if im_st != 200 or "# HELP" not in im_body or "cobordum_" not in im_body:
                            http_ok = False
                            errors.append(f"Internal /metrics failed: status={im_st}")

                        if os.name == "posix" and os.uname().sysname in ("Linux", "Darwin"):
                            try:
                                st, _, script = http_get(f"{api_base}/install/cobordum-daemon.sh")
                                if st != 200:
                                    raise ValueError(f"Installer HTTP status {st}")
                                smoke_daemon_installer(script, daemon_bin, tmp_path, f"{api_base}/api/v1")
                            except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
                                http_ok = False
                                errors.append(f"Daemon installer smoke failed: {exc}")
                finally:
                    if proc.poll() is None:
                        if os.name == "posix" and hasattr(signal, "SIGTERM"):
                            proc.send_signal(signal.SIGTERM)
                        else:
                            proc.terminate()
                        try:
                            proc.wait(timeout=10)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                            proc.wait(timeout=5)

            metrics["http_checks_passed"] = http_ok
            checks.append(
                {
                    "id": "ephemeral_serve_smoke",
                    "status": "PASS" if http_ok else "FAIL",
                    "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                    "details": {
                        "http_checks_passed": http_ok,
                        "public_metrics_isolated_404": metrics["public_metrics_isolated_404"],
                    },
                }
            )

            # 5. Read-only audit-verify with exported public key file (no signing seed)
            no_seed_env = {k: v for k, v in prod_env.items() if k != "COBORDUM_PQC_SIGNING_SEED_B64"}
            no_seed_env["COBORDUM_ALLOW_INSECURE_DEV_DEFAULTS"] = "0"
            av_valid = False
            dur_av = 0.0
            if pqc_pubkey_path.is_file():
                rc_av, out_av, err_av, dur_av = run_cmd(
                    [
                        str(cobordum_bin),
                        "--log-level",
                        "error",
                        "audit-verify",
                        "--pqc-public-key-file",
                        str(pqc_pubkey_path),
                    ],
                    cwd=root,
                    env=no_seed_env,
                )
                if rc_av == 0:
                    try:
                        av_json = json.loads(out_av)
                        av_valid = bool(av_json.get("verification", {}).get("valid") is True)
                    except json.JSONDecodeError as exc:
                        errors.append(f"Invalid audit-verify JSON: {exc}")
                else:
                    errors.append(f"audit-verify failed (rc={rc_av}): {(err_av or out_av).strip()[:400]}")
            else:
                errors.append("Skipped audit-verify because /api/v1/pqc/public-keys was not fetched")

            metrics["audit_verify_valid"] = av_valid
            checks.append(
                {
                    "id": "audit_verify_sqlite",
                    "status": "PASS" if av_valid else "FAIL",
                    "duration_ms": dur_av,
                    "details": {"valid": av_valid},
                }
            )

            # 6. cobordum-daemon install / status / uninstall lifecycle
            t0 = time.perf_counter()
            state_dir = tmp_path / "daemon-state"
            daemon_env = dict(os.environ)
            daemon_env["COBORDUM_MACHINE_TOKEN"] = "cbdm_ci_smoke_token"
            rc_in, out_in, err_in, _ = run_cmd(
                [
                    str(daemon_bin),
                    "--state-dir",
                    str(state_dir),
                    "install",
                    "--no-start",
                    "--release-manifest-url",
                    "https://example.invalid/release-manifest.json",
                ],
                env=daemon_env,
            )
            rc_st, out_st, err_st, _ = run_cmd([str(daemon_bin), "--state-dir", str(state_dir), "status"])
            rc_un, out_un, err_un, _ = run_cmd(
                [str(daemon_bin), "--state-dir", str(state_dir), "uninstall", "--yes"]
            )
            daemon_ok = False
            if rc_in == 0 and rc_st == 0 and rc_un == 0:
                try:
                    j_in = json.loads(out_in)
                    j_st = json.loads(out_st)
                    j_un = json.loads(out_un)
                    daemon_ok = (
                        j_in.get("status") == "installed"
                        and j_st.get("configured") is True
                        and j_un.get("status") == "uninstalled"
                    )
                except json.JSONDecodeError as exc:
                    errors.append(f"Invalid daemon lifecycle JSON: {exc}")
            if not daemon_ok:
                errors.append(
                    f"Daemon lifecycle failed: in=({rc_in},{err_in.strip()[:120]}) "
                    f"st=({rc_st},{err_st.strip()[:120]}) un=({rc_un},{err_un.strip()[:120]})"
                )
            metrics["daemon_lifecycle_verified"] = daemon_ok
            checks.append(
                {
                    "id": "daemon_install_status_uninstall",
                    "status": "PASS" if daemon_ok else "FAIL",
                    "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                    "details": {"verified": daemon_ok},
                }
            )

    envelope = build_suite_envelope(
        suite=f"binary-{args.target}",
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
        f"[binary-{args.target}] status={envelope['status']} executed={metrics['executed']} "
        f"cli={metrics['cobordum_version']} daemon={metrics['daemon_version']}"
    )
    return 0 if envelope["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
