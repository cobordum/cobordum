"""Reconcile the review runner's result with its model files and probe inventory."""

from __future__ import annotations

import collections
import json
import sys
from typing import Any

from evidence_lib import canonical_json_bytes, counter, repo_root, sha256_bytes, sha256_file, unique_keys

sys.path.insert(0, str(repo_root()))
from review.verify import TABLES  # noqa: E402


def expected() -> dict[str, Any]:
    """Derive expected counts from the manifest, separately from the solver output."""
    root = repo_root() / "review"
    payload = (root / "expected.json").read_bytes()
    manifest = json.loads(payload, object_pairs_hook=unique_keys)
    paths = {p.name: p for p in (root / "formal").glob("*.smt2")}
    if not isinstance(manifest, dict) or set(manifest) != set(paths) or len(paths) < 45:
        raise ValueError("incomplete review model inventory")
    models = {}
    for name, answers in manifest.items():
        if not isinstance(answers, dict) or set(answers.values()) != {"sat", "unsat"}:
            raise ValueError(f"{name} needs both witnesses and negative queries")
        counts = collections.Counter(answers.values())
        models[name] = {
            "sha256": sha256_file(paths[name]), "sat": counts["sat"],
            "unsat": counts["unsat"], "sat_prefixes": counts["unsat"],
        }
    return {
        "expected_sha256": sha256_bytes(payload), "models": models, "core_controls": 62,
        "rust_comparisons": {f"{number}.{name}": count for (number, name), count in TABLES.items()},
    }


def problems(result: Any) -> list[str]:
    if not isinstance(result, dict):
        return ["missing review proof inventory"]
    try:
        required = expected()
    except (OSError, ValueError, TypeError) as exc:
        return [f"invalid review proof inputs: {exc}"]
    errors = []
    if result.get("expected_sha256") != required["expected_sha256"]:
        errors.append("review/expected.json digest mismatch")
    if counter(result, "core_controls") != required["core_controls"]:
        errors.append("incorrect review core premise count")
    for section in ("models", "rust_comparisons"):
        observed = result.get(section)
        if not isinstance(observed, dict) or set(observed) != set(required[section]):
            errors.append(f"review {section} inventory mismatch")
            continue
        for key, wanted in required[section].items():
            # Distinguish JSON numbers like 1.0 and booleans from integer counts.
            if canonical_json_bytes(observed[key]) != canonical_json_bytes(wanted):
                errors.append(f"review {section} mismatch for {key}")
    return errors
