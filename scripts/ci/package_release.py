#!/usr/bin/env python3
"""Cross-platform release packager, SHA256SUMS generator, and fail-closed release-manifest.json builder."""

from __future__ import annotations

import argparse
import gzip
import os
import re
import shutil
import stat
import sys
import tarfile
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from evidence_lib import (  # noqa: E402
    CONTAINER_PLATFORMS, container_spdx_name, container_spdx_sha256, detect_git_metadata, read_json, repo_root,
    sha256_file, utc_now_iso, write_json,
)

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

CONTAINER_SBOMS = {
    platform: "cobordum-" + container_spdx_name(platform).replace(".json", ".sbom.json")
    for platform in CONTAINER_PLATFORMS
}

ALLOWED_EXTRA_RELEASE_FILES = {
    "release-manifest.json",
    "evidence-manifest.json",
    "EVIDENCE-SUMMARY.md",
    "formal-evidence.json",
    "cobordum-cyclonedx.sbom.json",
    *CONTAINER_SBOMS.values(),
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


def archive_name(target: str, version: str) -> str:
    if target not in TARGET_META or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?", version):
        raise ValueError(f"Unknown target or invalid release version: {target!r}, {version!r}")
    extension = "zip" if "windows" in target else "tar.gz"
    return f"cobordum-{version}-{target}.{extension}"


def cmd_package(args: argparse.Namespace) -> int:
    root = repo_root()
    try:
        arc_name = archive_name(args.target, args.version)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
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

    arc_path = out_dir / arc_name
    if "windows" in target:
        write_reproducible_zip(arc_path, entries)
    else:
        write_reproducible_tar_gz(arc_path, entries, mtime)

    arc_sha = sha256_file(arc_path)
    (out_dir / f"{arc_name}.sha256").write_text(f"{arc_sha}  {arc_name}\n", encoding="utf-8")

    # Emit installer-compatible raw daemon binary + .sha256 sidecar for /install/cobordum-daemon.sh
    meta = TARGET_META[target]
    raw_daemon_meta: Optional[Dict[str, Any]] = None
    if meta[4]:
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
        "os": meta[0],
        "arch": meta[1],
        "uname_arch": meta[2],
        "libc": meta[3],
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


def verify_asset(assets_dir: Path, expected_name: str, record: Dict[str, Any]) -> None:
    """Check both the artifact and the exact checksum line consumed by installers."""
    if record["filename"] != expected_name:
        raise ValueError(f"Expected {expected_name}, got {record['filename']!r}")
    path = assets_dir / expected_name
    digest = sha256_file(path)
    if digest != record["sha256"] or path.stat().st_size != record["size_bytes"]:
        raise ValueError(f"Digest or size mismatch for {expected_name}")
    checksum = assets_dir / f"{expected_name}.sha256"
    if checksum.read_text(encoding="utf-8") != f"{digest}  {expected_name}\n":
        raise ValueError(f"Checksum file mismatch for {expected_name}")


def cmd_manifest(args: argparse.Namespace) -> int:
    try:
        return assemble_manifest(args)
    except (OSError, KeyError, TypeError, ValueError) as exc:
        print(f"ERROR: Invalid release assets: {exc}", file=sys.stderr)
        return 1


def assemble_manifest(args: argparse.Namespace) -> int:
    root = repo_root()
    git_sha, _ = detect_git_metadata(root, args.git_sha, None)
    assets_dir = Path(args.assets_dir).resolve()
    base_url = args.download_base_url.rstrip("/")
    expected_targets = [t.strip() for t in (args.expected_targets or "").split(",") if t.strip()]
    evidence_dir = Path(args.evidence_dir).resolve() if args.evidence_dir else None

    for path in assets_dir.iterdir():
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"Expected regular release file: {path.name}")

    targets_map: Dict[str, Any] = {}
    tracked_release_files: set[str] = set()
    meta_files = sorted(assets_dir.glob("target-meta-*.json"))
    if not meta_files:
        print(f"ERROR: No target-meta-*.json files found in {assets_dir}", file=sys.stderr)
        return 1

    for meta_file in meta_files:
        info = read_json(meta_file)
        t = str(info["target"])
        if meta_file.name != f"target-meta-{t}.json" or t in targets_map:
            raise ValueError(f"Unexpected or duplicate target metadata: {meta_file.name}")
        expected_archive = archive_name(t, args.version)
        meta_row = TARGET_META[t]
        if tuple(info[k] for k in ("os", "arch", "uname_arch", "libc")) != meta_row[:4]:
            raise ValueError(f"Platform mismatch for {t}")
        arc = dict(info["archive"])
        verify_asset(assets_dir, expected_archive, arc)
        arc["url"] = f"{base_url}/{arc['filename']}"
        tracked_release_files.add(arc["filename"])

        bins = dict(info["binaries"])
        ext = ".exe" if "windows" in t else ""
        daemon_bin = dict(bins["cobordum-daemon"])
        expected_raw_daemon = meta_row[4]
        if (
            set(bins) != {"cobordum", "cobordum-daemon"}
            or bins["cobordum"]["filename"] != f"cobordum{ext}"
            or daemon_bin["filename"] != (expected_raw_daemon or f"cobordum-daemon{ext}")
        ):
            raise ValueError(f"Unexpected binary names for {t}")
        if expected_raw_daemon:
            verify_asset(assets_dir, expected_raw_daemon, daemon_bin)
            daemon_bin["url"] = f"{base_url}/{expected_raw_daemon}"
            tracked_release_files.add(expected_raw_daemon)
        bins["cobordum-daemon"] = daemon_bin

        # Cross-check against verified binary-<target>.json evidence when --evidence-dir supplied
        if evidence_dir is not None:
            ev_path = evidence_dir / f"binary-{t}.json"
            if not ev_path.is_file():
                print(f"ERROR: Missing verified binary evidence for {t}: {ev_path}", file=sys.stderr)
                return 1
            ev_data = read_json(ev_path)
            ev_metrics = ev_data.get("metrics", {}) or {}
            if (
                ev_data.get("suite") != f"binary-{t}" or ev_data.get("status") != "PASS"
                or ev_data.get("git_sha") != git_sha or ev_metrics.get("target") != t
            ):
                raise ValueError(f"Stale or unsuccessful smoke evidence for {t}")
            for name, record in (("archive", arc), ("cobordum", bins["cobordum"]), ("daemon", daemon_bin)):
                for field in ("sha256", "size_bytes"):
                    if ev_metrics.get(f"{name}_{field}") != record[field]:
                        raise ValueError(f"{name} {field} for {t} disagrees with smoke evidence")

        targets_map[t] = {
            "os": info["os"],
            "arch": info["arch"],
            "uname_arch": info["uname_arch"],
            "libc": info["libc"],
            "archive": arc,
            "binaries": bins,
        }

    if expected_targets:
        if set(expected_targets) != set(targets_map):
            raise ValueError(f"Release target mismatch: {sorted(set(expected_targets) ^ set(targets_map))}")

    # Validate the complete inventory before writing any output or removing helper files.
    allowed_files = tracked_release_files | {f"{name}.sha256" for name in tracked_release_files}
    allowed_files |= ALLOWED_EXTRA_RELEASE_FILES | {"SHA256SUMS.txt"} | {p.name for p in meta_files}
    for item in assets_dir.iterdir():
        if item.name not in allowed_files:
            raise ValueError(f"Unexpected stray file in release assets dir: {item.name}")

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
            "platforms": list(CONTAINER_PLATFORMS),
        },
        "targets": targets_map,
    }
    sboms = {platform: assets_dir / name for platform, name in CONTAINER_SBOMS.items()}
    if evidence_dir is not None and (
        args.container_image or args.container_digest or any(path.exists() for path in sboms.values())
    ):
        suite = read_json(evidence_dir / "container.json")
        if suite["suite"] != "container" or suite["status"] != "PASS" or suite["git_sha"] != git_sha:
            raise ValueError("Stale or unsuccessful container evidence")
        metrics = suite["metrics"]
        if metrics["image"] != f"{args.container_image}@{args.container_digest}":
            raise ValueError("Container image disagrees with published evidence")
        manifest["container"]["spdx"] = {}
        for platform, path in sboms.items():
            sbom_sha = container_spdx_sha256(path, metrics, platform)
            if sbom_sha != metrics["spdx"][platform]["sha256"]:
                raise ValueError(f"Released {platform} container SPDX disagrees with published evidence")
            manifest["container"]["spdx"][platform] = {
                "filename": path.name, "sha256": sbom_sha,
                "subject_digest": metrics["spdx"][platform]["subject_digest"],
            }
    manifest_path = assets_dir / "release-manifest.json"
    write_json(manifest_path, manifest)

    checksum_lines: List[str] = []
    for item in sorted(assets_dir.iterdir(), key=lambda p: p.name):
        if item.name == "SHA256SUMS.txt" or item in meta_files:
            continue
        checksum_lines.append(f"{sha256_file(item)}  {item.name}")

    sums_path = assets_dir / "SHA256SUMS.txt"
    sums_path.write_text("\n".join(checksum_lines) + "\n", encoding="utf-8")
    for meta_file in meta_files:
        meta_file.unlink()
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
