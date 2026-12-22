#!/usr/bin/env python3
"""Bind a native image's pre-push checks to a digest in the published index."""

from __future__ import annotations

import argparse
import json
import re
import time
from pathlib import Path

from evidence_lib import canonical_json_bytes, redact_secrets, run_cmd, sha256_bytes, write_json

DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


def runtime_sha256(image: dict) -> str:
    """Compare Docker's effective runtime config and ordered uncompressed layer IDs.

    Local Docker IDs and registry manifest digests can identify different objects.
    Compression, export metadata and index attestations are outside this comparison.
    """
    config = image.get("Config")
    rootfs = image.get("RootFS")
    if not isinstance(config, dict) or not config or not isinstance(rootfs, dict):
        raise ValueError("missing image configuration or root filesystem")
    layers = rootfs.get("Layers")
    if (rootfs.get("Type") != "layers" or not isinstance(layers, list) or not layers
            or not all(isinstance(d, str) and DIGEST.fullmatch(d) for d in layers)):
        raise ValueError("invalid filesystem layer IDs")
    return sha256_bytes(canonical_json_bytes({
        "os": image["Os"], "architecture": image["Architecture"],
        "os_version": image.get("OsVersion"), "variant": image.get("Variant"),
        "config": config, "layers": layers,
    }))


def platform_manifests(index: dict) -> dict[str, str]:
    """Collect just the native runtime manifests, retaining the original index for publication."""
    manifests = {}
    for entry in index["manifests"]:
        platform = entry["platform"]
        name = f"{platform['os']}/{platform['architecture']}"
        if name == "unknown/unknown":  # BuildKit provenance and SBOM descriptors.
            continue
        if name in manifests or not DIGEST.fullmatch(entry["digest"]):
            raise ValueError(f"duplicate or invalid OCI platform descriptor for {name}")
        manifests[name] = entry["digest"]
    return manifests


def docker(*args: str) -> str:
    rc, out, err, _ = run_cmd(["docker", *args])
    if rc:
        raise ValueError(f"docker {args[0]} failed ({rc}): {err[:250]}")
    return out


def check_pushed_runtime(suite: dict, repository: str, index_digest: str, platform: str) -> None:
    metrics = suite["metrics"]
    if (suite["status"] != "PASS" or suite["suite"] != f"container-{platform.split('/')[-1]}"
            or metrics["runtime_platform"] != platform or not DIGEST.fullmatch(index_digest)):
        raise ValueError("expected a passing native suite and a valid pushed digest")

    index_ref = f"{repository}@{index_digest}"
    index = json.loads(docker("buildx", "imagetools", "inspect", "--raw", index_ref))
    manifests = platform_manifests(index)
    if set(manifests) != {platform}:
        raise ValueError(f"expected only {platform} in {index_ref}")
    ref = f"{repository}@{manifests[platform]}"
    docker("pull", "--platform", platform, ref)
    image, = json.loads(docker("image", "inspect", ref))
    observed = runtime_sha256(image)
    metrics.update(runtime_manifest=ref, published_runtime_sha256=observed)
    if observed != metrics["runtime_sha256"]:
        raise ValueError(f"published runtime for {ref} differs from tested image")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", required=True, type=Path)
    parser.add_argument("--image", required=True)
    parser.add_argument("--digest", required=True)
    parser.add_argument("--platform", required=True, choices=["linux/amd64", "linux/arm64"])
    args = parser.parse_args()
    suite = json.loads(args.suite.read_bytes())
    start = time.perf_counter()
    try:
        check_pushed_runtime(suite, args.image, args.digest, args.platform)
    except (AttributeError, KeyError, OSError, TypeError, ValueError) as exc:
        suite["status"] = "FAIL"
        suite["errors"].append(redact_secrets(str(exc)))
        print(suite["errors"][-1])
    elapsed = round((time.perf_counter() - start) * 1000, 2)
    suite["checks"].append({
        "id": "published_runtime_matches_local", "status": suite["status"],
        "duration_ms": elapsed, "details": {"index": f"{args.image}@{args.digest}"},
    })
    suite["duration_ms"] = round(suite["duration_ms"] + elapsed, 2)
    write_json(args.suite, suite)
    return 0 if suite["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
