#!/usr/bin/env python3
"""Point the release tags at the container index that passed the CD evidence gate."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict

sys.path.insert(0, str(Path(__file__).resolve().parent))
from container_runtime import DIGEST, docker  # noqa: E402
from evidence_lib import read_json, redact_secrets  # noqa: E402

TAG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")


def promote(suite: Dict[str, Any], image: str, digest: str) -> None:
    ghcr = suite["metrics"]["ghcr"]
    tags = ghcr["tags"]
    if suite["suite"] != "container" or suite["status"] != "PASS" or ghcr["pushed"] is not True:
        raise ValueError("expected passing evidence for a published container")
    if not image or not DIGEST.fullmatch(digest) or (ghcr["image"], ghcr["digest"]) != (image, digest):
        raise ValueError("published container differs from the verified evidence")
    if not isinstance(tags, list) or not tags or not all(isinstance(t, str) and TAG.fullmatch(t) for t in tags):
        raise ValueError("missing or invalid release tags")

    refs = [f"{image}:{tag}" for tag in tags]
    docker("buildx", "imagetools", "create", *(arg for ref in refs for arg in ("-t", ref)), f"{image}@{digest}")
    # Buildx could write a new index instead of copying this one, which would have no evidence.
    for ref in refs:
        observed = json.loads(docker("buildx", "imagetools", "inspect", ref, "--format", "{{json .Manifest.Digest}}"))
        if observed != digest:
            raise ValueError(f"{ref} resolves to {observed}, expected {digest}")
        print(f"{ref} -> {digest}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", required=True, type=Path, help="container.json from the verified evidence bundle")
    parser.add_argument("--image", required=True)
    parser.add_argument("--digest", required=True)
    args = parser.parse_args()
    try:
        promote(read_json(args.suite), args.image, args.digest)
    except (KeyError, OSError, TypeError, ValueError) as exc:
        print(f"ERROR: Release tags not promoted: {redact_secrets(str(exc))}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
