#!/usr/bin/env python3
"""Cross-platform release packager, SHA256SUMS generator, and fail-closed release-manifest.json builder."""

from __future__ import annotations

import argparse
import gzip
import json
import os
import shutil
import stat
import sys
import tarfile
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from evidence_lib import detect_git_metadata, repo_root, sha256_file, utc_now_iso, write_json  # noqa: E402

# Mapping from Rust target triple to (os, arch, uname_arch, libc, installer_daemon_name)
TARGET_META: Dict[str, Tuple[str, str, str, str, Optional[str]]] = {
    "x86_64-unknown-linux-gnu": ("linux", "x86_64", "amd64", "glibc", None),
    "aarch64-unknown-linux-gnu": ("linux", "aarch64", "arm64", "glibc", None),
    "x86_64-unknown-linux-musl": ("linux", "x86_64", "amd64", "musl", "cobordum-daemon-linux-amd64"),
    "aarch64-unknown-linux-musl": ("linux", "aarch64", "arm64", "musl", "cobordum-daemon-linux-arm64"),
    "aarch64-apple-darwin": ("macos", "aarch64", "arm64", "darwin", "cobordum-daemon-darwin-arm64"),
    "x86_64-apple-darwin": ("macos", "x86_64", "amd64", "darwin", "cobordum-daemon-darwin-amd64"),
    "x86_64-pc-windows-msvc": ("windows", "x86_64", "amd64", "msvc", None),
}

ALLOWED_EXTRA_RELEASE_FILES = {
    "release-manifest.json",
    "evidence-manifest.json",
    "EVIDENCE-SUMMARY.md",
    "formal-evidence.json",
    "cobordum-cyclonedx.sbom.json",
    "cobordum-container-spdx.sbom.json",
}


def write_reproducible_tar_gz(archive_path: Path, entries: List[Tuple[Path, str, int]], mtime: int) -> None:
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    with archive_path.open("wb") as raw_fh:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw_fh, mtime=mtime) as gz_fh:
            with tarfile.open(fileobj=gz_fh, mode="w", format=tarfile.PAX_FORMAT) as tf:
                for src, arcname, mode in sorted(entries, key=lambda x: x[1]):
                    info = tf.gettarinfo(str(src), arcname=arcname)
                    info.uid = 0
                    info.gid = 0
                    info.uname = ""
                    info.gname = ""
                    info.mtime = mtime
                    info.mode = mode
                    with src.open("rb") as fh:
                        tf.addfile(info, fh)


def write_reproducible_zip(archive_path: Path, entries: List[Tuple[Path, str, int]]) -> None:
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for src, arcname, _ in sorted(entries, key=lambda x: x[1]):
            zinfo = zipfile.ZipInfo(filename=arcname, date_time=(2026, 1, 1, 0, 0, 0))
            zinfo.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(zinfo, src.read_bytes())


def cmd_package(args: argparse.Namespace) -> int:
    root = repo_root()
    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    target = args.target
    ext = ".exe" if "windows" in target else ""
    cli_bin = Path(args.cobordum_bin).resolve()
    daemon_bin = Path(args.daemon_bin).resolve()
    if not cli_bin.is_file() or not daemon_bin.is_file():
        print(f"ERROR: Missing binaries: cli={cli_bin} daemon={daemon_bin}", file=sys.stderr)
        return 1

    mtime = int(os.environ.get("SOURCE_DATE_EPOCH", "1767225600"))
    entries: List[Tuple[Path, str, int]] = [
        (cli_bin, f"cobordum{ext}", 0o755),
        (daemon_bin, f"cobordum-daemon{ext}", 0o755),
        (root / "README.md", "README.md", 0o644),
        (root / "api" / "openapi" / "openapi.yaml", "api/openapi/openapi.yaml", 0o644),
    ]
    license_file = root / "LICENSE"
    if license_file.is_file():
        entries.append((license_file, "LICENSE", 0o644))

    if "windows" in target:
        arc_name = f"cobordum-{args.version}-{target}.zip"
        arc_path = out_dir / arc_name
        write_reproducible_zip(arc_path, entries)
    else:
        arc_name = f"cobordum-{args.version}-{target}.tar.gz"
        arc_path = out_dir / arc_name
        write_reproducible_tar_gz(arc_path, entries, mtime)

    arc_sha = sha256_file(arc_path)
    (out_dir / f"{arc_name}.sha256").write_text(f"{arc_sha}  {arc_name}\n", encoding="utf-8")

    # Emit installer-compatible raw daemon binary + .sha256 sidecar for /install/cobordum-daemon.sh
    meta = TARGET_META.get(target)
    raw_daemon_meta: Optional[Dict[str, Any]] = None
    if meta and meta[4]:
        raw_name = meta[4]
        raw_dst = out_dir / raw_name
        shutil.copy2(daemon_bin, raw_dst)
        raw_dst.chmod(
            stat.S_IRUSR
            | stat.S_IWUSR
            | stat.S_IXUSR
            | stat.S_IRGRP
            | stat.S_IXGRP
            | stat.S_IROTH
            | stat.S_IXOTH
        )
        raw_sha = sha256_file(raw_dst)
        (out_dir / f"{raw_name}.sha256").write_text(f"{raw_sha}  {raw_name}\n", encoding="utf-8")
        raw_daemon_meta = {
            "filename": raw_name,
            "sha256": raw_sha,
            "size_bytes": raw_dst.stat().st_size,
        }

    target_meta = {
        "target": target,
        "os": meta[0] if meta else "unknown",
        "arch": meta[1] if meta else "unknown",
        "uname_arch": meta[2] if meta else "unknown",
        "libc": meta[3] if meta else "unknown",
        "archive": {
            "filename": arc_name,
            "sha256": arc_sha,
            "size_bytes": arc_path.stat().st_size,
        },
        "binaries": {
            "cobordum": {
                "filename": f"cobordum{ext}",
                "sha256": sha256_file(cli_bin),
                "size_bytes": cli_bin.stat().st_size,
            },
            "cobordum-daemon": raw_daemon_meta
            or {
                "filename": f"cobordum-daemon{ext}",
                "sha256": sha256_file(daemon_bin),
                "size_bytes": daemon_bin.stat().st_size,
            },
        },
    }
    write_json(out_dir / f"target-meta-{target}.json", target_meta)
    print(f"[package_release] packaged {arc_name} ({arc_path.stat().st_size} bytes, sha256={arc_sha[:12]})")
    return 0


def cmd_manifest(args: argparse.Namespace) -> int:
    root = repo_root()
    git_sha, _ = detect_git_metadata(root, args.git_sha, None)
    assets_dir = Path(args.assets_dir).resolve()
    base_url = args.download_base_url.rstrip("/")
    expected_targets = [t.strip() for t in (args.expected_targets or "").split(",") if t.strip()]
    evidence_dir = Path(args.evidence_dir).resolve() if args.evidence_dir else None

    # Fail closed if unexpected subdirectories landed inside assets_dir (e.g., nested artifact upload)
    subdirs = [p.name for p in sorted(assets_dir.iterdir()) if p.is_dir()]
    if subdirs:
        print(f"ERROR: Unexpected subdirectories inside release assets dir: {subdirs}", file=sys.stderr)
        return 1

    targets_map: Dict[str, Any] = {}
    tracked_release_files: set[str] = set()
    meta_files = sorted(assets_dir.glob("target-meta-*.json"))
    if not meta_files:
        print(f"ERROR: No target-meta-*.json files found in {assets_dir}", file=sys.stderr)
        return 1

    for meta_file in meta_files:
        info = json.loads(meta_file.read_text(encoding="utf-8"))
        t = str(info["target"])
        arc = dict(info["archive"])
        arc_file = assets_dir / arc["filename"]
        if not arc_file.is_file():
            print(f"ERROR: Missing release archive for {t}: {arc['filename']}", file=sys.stderr)
            return 1
        actual_arc_sha = sha256_file(arc_file)
        if actual_arc_sha != arc["sha256"]:
            print(f"ERROR: Archive SHA-256 mismatch for {t}: disk={actual_arc_sha} meta={arc['sha256']}", file=sys.stderr)
            return 1
        arc["url"] = f"{base_url}/{arc['filename']}"
        tracked_release_files.add(arc["filename"])

        bins = dict(info["binaries"])
        daemon_bin = dict(bins["cobordum-daemon"])
        meta_row = TARGET_META.get(t)
        expected_raw_daemon = meta_row[4] if meta_row else None
        if expected_raw_daemon:
            raw_path = assets_dir / expected_raw_daemon
            if not raw_path.is_file():
                print(f"ERROR: Missing raw daemon installer binary for {t}: {expected_raw_daemon}", file=sys.stderr)
                return 1
            actual_raw_sha = sha256_file(raw_path)
            if actual_raw_sha != daemon_bin["sha256"]:
                print(
                    f"ERROR: Raw daemon SHA-256 mismatch for {t}: disk={actual_raw_sha} meta={daemon_bin['sha256']}",
                    file=sys.stderr,
                )
                return 1
            daemon_bin["url"] = f"{base_url}/{expected_raw_daemon}"
            tracked_release_files.add(expected_raw_daemon)
        bins["cobordum-daemon"] = daemon_bin

        # Cross-check against verified binary-<target>.json evidence when --evidence-dir supplied
        if evidence_dir is not None:
            ev_path = evidence_dir / f"binary-{t}.json"
            if not ev_path.is_file():
                print(f"ERROR: Missing verified binary evidence for {t}: {ev_path}", file=sys.stderr)
                return 1
            ev_data = json.loads(ev_path.read_text(encoding="utf-8"))
            ev_metrics = ev_data.get("metrics", {}) or {}
            if ev_metrics.get("archive_sha256") != actual_arc_sha:
                print(
                    f"ERROR: Release archive SHA-256 for {t} does not match verified smoke evidence "
                    f"(disk={actual_arc_sha} evidence={ev_metrics.get('archive_sha256')})",
                    file=sys.stderr,
                )
                return 1
            if ev_metrics.get("daemon_sha256") != daemon_bin["sha256"]:
                print(
                    f"ERROR: Daemon SHA-256 for {t} does not match verified smoke evidence",
                    file=sys.stderr,
                )
                return 1

        targets_map[t] = {
            "os": info["os"],
            "arch": info["arch"],
            "uname_arch": info["uname_arch"],
            "libc": info["libc"],
            "archive": arc,
            "binaries": bins,
        }

    if expected_targets:
        missing_targets = [t for t in expected_targets if t not in targets_map]
        if missing_targets:
            print(f"ERROR: Missing required release targets: {missing_targets}", file=sys.stderr)
            return 1

    manifest: Dict[str, Any] = {
        "schema_version": 1,
        "version": args.version,
        "tag": args.tag,
        "git_sha": git_sha,
        "published_at": utc_now_iso(),
        "checksums_url": f"{base_url}/SHA256SUMS.txt",
        "container": {
            "image": args.container_image or "",
            "digest": args.container_digest or "",
            "platforms": ["linux/amd64", "linux/arm64"],
        },
        "targets": targets_map,
    }
    manifest_path = assets_dir / "release-manifest.json"
    write_json(manifest_path, manifest)

    # Remove helper target-meta-*.json files before generating final SHA256SUMS.txt
    for meta_file in meta_files:
        meta_file.unlink()

    allowed_files = tracked_release_files | ALLOWED_EXTRA_RELEASE_FILES
    checksum_lines: List[str] = []
    for item in sorted(assets_dir.iterdir(), key=lambda p: p.name):
        if not item.is_file() or item.name == "SHA256SUMS.txt" or item.name.endswith(".sha256"):
            continue
        if item.name not in allowed_files:
            print(f"ERROR: Unexpected stray file in release assets dir: {item.name}", file=sys.stderr)
            return 1
        checksum_lines.append(f"{sha256_file(item)}  {item.name}")

    sums_path = assets_dir / "SHA256SUMS.txt"
    sums_path.write_text("\n".join(checksum_lines) + "\n", encoding="utf-8")
    print(
        f"[package_release] wrote release-manifest.json ({len(targets_map)} targets) "
        f"and SHA256SUMS.txt ({len(checksum_lines)} entries)"
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Cobordum multi-OS release packager & manifest generator")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_pkg = sub.add_parser("package", help="Package binaries for a single target triple")
    p_pkg.add_argument("--target", required=True)
    p_pkg.add_argument("--version", required=True)
    p_pkg.add_argument("--cobordum-bin", required=True)
    p_pkg.add_argument("--daemon-bin", required=True)
    p_pkg.add_argument("--out-dir", required=True)

    p_man = sub.add_parser("manifest", help="Generate release-manifest.json and SHA256SUMS.txt")
    p_man.add_argument("--assets-dir", required=True)
    p_man.add_argument("--version", required=True)
    p_man.add_argument("--tag", required=True)
    p_man.add_argument("--download-base-url", required=True)
    p_man.add_argument("--container-image", default="")
    p_man.add_argument("--container-digest", default="")
    p_man.add_argument("--expected-targets", default="")
    p_man.add_argument("--evidence-dir", default=None)
    p_man.add_argument("--git-sha", default=None)

    args = parser.parse_args()
    if args.cmd == "package":
        return cmd_package(args)
    return cmd_manifest(args)


if __name__ == "__main__":
    raise SystemExit(main())
