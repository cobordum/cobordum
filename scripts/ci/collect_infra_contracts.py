#!/usr/bin/env python3
"""Collect infrastructure & API contract evidence: Kustomize, zero-Nginx, Gateway API, OpenAPI, examples."""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import shutil
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parent))
from evidence_lib import (  # noqa: E402
    EXPECTED_EXAMPLES,
    build_suite_envelope,
    detect_git_metadata,
    make_artifact_record,
    repo_root,
    run_cmd,
    sha256_bytes,
    validate_openapi_yaml,
    write_json,
)

OVERLAYS = {
    "base": "deploy/k8s/base",
    "local-kind": "deploy/k8s/overlays/local-kind",
    "production": "deploy/k8s/overlays/production",
    "gateway-api": "deploy/k8s/overlays/gateway-api",
}


def resolve_kustomize_cmd() -> List[str]:
    if shutil.which("kubectl"):
        return ["kubectl", "kustomize"]
    if shutil.which("kustomize"):
        return ["kustomize", "build"]
    return []


def split_yaml_docs(rendered: str) -> List[str]:
    return [doc for doc in re.split(r"(?m)^---\s*$", rendered) if doc.strip()]


def check_overlay_roles(name: str, docs: List[str]) -> List[str]:
    """Check role, zone and secret bindings in Kustomize's normalized YAML output."""
    violations: List[str] = []
    if name == "local-kind":
        if any("monitoring.coreos.com/" in doc for doc in docs):
            violations.append("local-kind requires optional Prometheus Operator CRDs")
        seed = re.search(r'''(?m)^  COBORDUM_PQC_SIGNING_SEED_B64: ["']?([A-Za-z0-9+/=]+)["']?$''', "\n".join(docs))
        try:
            if not seed or len(base64.b64decode(seed.group(1), validate=True)) != 32:
                violations.append("local-kind needs one shared 32-byte development signing seed")
        except ValueError:
            violations.append("invalid development signing seed encoding")
    if name == "production":
        for role in ("llm", "exec"):
            worker = f"cobordum-{role}-worker"
            deployments = [
                doc for doc in docs
                if "kind: Deployment" in doc.splitlines() and f"  name: {worker}" in doc.splitlines()
            ]
            if len(deployments) != 1:
                violations.append(f"expected exactly one {worker} Deployment")
                continue
            doc = deployments[0]
            secret_refs = re.findall(r"(?m)^\s*- secretRef:\n\s+name: (\S+)$", doc)
            if (
                secret_refs != [f"cobordum-{role}-secrets"]
                or f"        cobordum.io/zone: {role}-sandbox" not in doc.splitlines()
                or f"        - {role}-worker" not in doc.splitlines()
            ):
                violations.append(f"incorrect zone, command or secret binding for {worker}")
    return violations


def check_metrics_targets(docs: List[str]) -> List[str]:
    """Every long-running role records its own metrics, so each needs a port and a monitor."""
    violations: List[str] = []
    monitors = [doc for doc in docs if re.search(r"(?m)^kind: (Service|Pod)Monitor$", doc)]
    for doc in docs:
        name = re.search(r"(?m)^  name: (cobordum-\S+)$", doc)
        if "kind: Deployment" not in doc.splitlines() or not name:
            continue
        if not re.search(r"(?m)^\s*- containerPort: 9090\n\s+name: metrics$", doc):
            violations.append(f"Deployment/{name[1]} declares no metrics port")
        # local-kind has no Prometheus Operator and therefore no monitors.
        target = rf"(?m)^\s+(app\.kubernetes\.io/name:|-) {re.escape(name[1])}$"
        if monitors and not any(re.search(target, monitor) for monitor in monitors):
            violations.append(f"no monitor scrapes Deployment/{name[1]}")
    return violations


PUBLIC_PATHS = ("/api", "/mcp", "/oauth", "/.well-known", "/install")


def check_public_paths(docs: List[str]) -> List[str]:
    """Every Ingress or HTTPRoute must route all paths that clients discover."""
    violations: List[str] = []
    for doc in docs:
        kind = re.search(r"(?m)^kind:\s*(Ingress|HTTPRoute)\s*$", doc)
        if kind:
            routed = re.findall(r"(?m)^[\s-]*(?:path|value):\s*(/\S*)\s*$", doc)
            violations += [f"{kind.group(1)} does not route {p}" for p in PUBLIC_PATHS if p not in routed]
    return violations


def check_per_workload_hardening(docs: List[str]) -> tuple[bool, List[str]]:
    """Verify every Deployment/Job/StatefulSet workload starting with cobordum- is hardened individually."""
    violations: List[str] = []
    workloads_checked = 0
    for doc in docs:
        kind_m = re.search(r"(?m)^kind:\s*(\S+)\s*$", doc)
        if not kind_m or kind_m.group(1) not in ("Deployment", "Job", "StatefulSet"):
            continue
        name_m = re.search(r"(?m)^metadata:\s*\n(?:[ \t]+.*\n)*?[ \t]+name:\s*(\S+)\s*$", doc)
        wname = name_m.group(1) if name_m else "<unnamed>"
        if not wname.startswith("cobordum-"):
            continue
        workloads_checked += 1
        required_tokens = [
            ("runAsNonRoot: true", "runAsNonRoot: true"),
            ("runAsUser: 65532", "runAsUser: 65532"),
            ("readOnlyRootFilesystem: true", "readOnlyRootFilesystem: true"),
            ("allowPrivilegeEscalation: false", "allowPrivilegeEscalation: false"),
            ("automountServiceAccountToken: false", "automountServiceAccountToken: false"),
        ]
        for label, tok in required_tokens:
            if tok not in doc:
                violations.append(f"{kind_m.group(1)}/{wname} missing {label}")
        if not re.search(r"drop:\s*(?:\[\s*\"?ALL\"?\s*\]|\n\s*-\s*\"?ALL\"?)", doc):
            violations.append(f"{kind_m.group(1)}/{wname} missing capabilities.drop ALL")

    if workloads_checked == 0:
        violations.append("No cobordum-* workloads found in rendered Kustomize overlay")
    return len(violations) == 0, violations


def main() -> int:
    parser = argparse.ArgumentParser(description="Collect K8s, OpenAPI, and example manifest evidence")
    parser.add_argument("--output", required=True, help="Path to output infra-contracts.json")
    parser.add_argument("--cobordum-bin", required=True, help="Path to compiled cobordum binary")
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

    # 1. Kustomize overlays + zero-Nginx + Gateway API + per-workload hardening invariants
    kustomize_cmd = resolve_kustomize_cmd()
    overlay_metrics: Dict[str, Any] = {}
    k8s_t0 = time.perf_counter()
    k8s_ok = True

    if not kustomize_cmd:
        k8s_ok = False
        errors.append("Neither kubectl nor kustomize found on PATH")
    else:
        for name, rel_path in OVERLAYS.items():
            rc, out, err, dur = run_cmd([*kustomize_cmd, str(root / rel_path)], cwd=root)
            if rc != 0:
                k8s_ok = False
                errors.append(f"kustomize failed for {name}: {(err or out).strip()[:400]}")
                overlay_metrics[name] = {"error": True, "nginx_matches": 0}
                continue

            docs = split_yaml_docs(out)
            nginx_matches = len(
                re.findall(r"nginx\.ingress\.kubernetes\.io|ingressClassName:\s*nginx", out, re.IGNORECASE)
            )
            ingress_count = len(re.findall(r"(?m)^kind:\s*Ingress\s*$", out))
            httproute_count = len(re.findall(r"(?m)^kind:\s*HTTPRoute\s*$", out))
            _, hardening_violations = check_per_workload_hardening(docs)
            hardening_violations.extend(check_overlay_roles(name, docs))
            hardening_violations.extend(check_metrics_targets(docs))
            hardening_violations.extend(check_public_paths(docs))
            hardened_ok = not hardening_violations

            routing_exposes_metrics = False
            for doc in docs:
                if re.search(r"(?m)^kind:\s*(Ingress|HTTPRoute)\s*$", doc):
                    if "/metrics" in doc or re.search(r"port:\s*9090\b|number:\s*9090\b", doc):
                        routing_exposes_metrics = True

            info: Dict[str, Any] = {
                "sha256": sha256_bytes(out.encode("utf-8")),
                "resource_count": len(docs),
                "nginx_matches": nginx_matches,
                "ingress_count": ingress_count,
                "httproute_count": httproute_count,
                "hardened_security_context": hardened_ok,
                "routing_exposes_metrics": routing_exposes_metrics,
                "duration_ms": dur,
            }

            if nginx_matches > 0:
                k8s_ok = False
                errors.append(f"Overlay {name} violates zero-Nginx contract ({nginx_matches} matches)")
            if not hardened_ok:
                k8s_ok = False
                errors.append(f"Overlay {name} hardening violations: {hardening_violations[:5]}")
            if routing_exposes_metrics:
                k8s_ok = False
                errors.append(f"Overlay {name} exposes /metrics or port 9090 via Ingress/HTTPRoute")

            if name == "gateway-api":
                if ingress_count != 0:
                    k8s_ok = False
                    errors.append(f"gateway-api overlay must have 0 Ingress resources (found {ingress_count})")
                if httproute_count < 1 or "gateway.networking.k8s.io/v1" not in out:
                    k8s_ok = False
                    errors.append("gateway-api overlay missing gateway.networking.k8s.io/v1 HTTPRoute")

            if name == "production":
                dual_sandbox = bool(re.search(r'COBORDUM_SANDBOX_MODE:\s*"?dual"?', out))
                no_direct_worker = not any(
                    re.search(r"(?m)^kind:\s*(Deployment|HorizontalPodAutoscaler)\s*$", d)
                    and re.search(r"(?m)^  name: cobordum-worker\s*$", d)
                    for d in docs
                )
                info["dual_sandbox"] = dual_sandbox
                info["direct_worker_removed"] = no_direct_worker
                if not dual_sandbox:
                    k8s_ok = False
                    errors.append("production overlay missing COBORDUM_SANDBOX_MODE=dual")
                if not no_direct_worker:
                    k8s_ok = False
                    errors.append("production overlay did not remove the direct worker Deployment and HPA")

            overlay_metrics[name] = info

    checks.append(
        {
            "id": "kustomize_k8s_contracts",
            "status": "PASS" if k8s_ok else "FAIL",
            "duration_ms": round((time.perf_counter() - k8s_t0) * 1000.0, 2),
            "details": {"overlays_checked": list(overlay_metrics.keys())},
        }
    )

    # 2. OpenAPI 3.1.x structural validation
    openapi_path = root / "api" / "openapi" / "openapi.yaml"
    oa_t0 = time.perf_counter()
    oa_ok, oa_metrics, oa_errs = validate_openapi_yaml(openapi_path)
    if oa_metrics.get("path_count", 0) < 50 or oa_metrics.get("operation_count", 0) < 150:
        oa_ok = False
        oa_errs.append(
            f"OpenAPI route count below threshold: paths={oa_metrics.get('path_count')}, "
            f"ops={oa_metrics.get('operation_count')}"
        )
    errors.extend(oa_errs)
    artifacts.append(make_artifact_record(root, openapi_path))
    checks.append(
        {
            "id": "openapi_contract",
            "status": "PASS" if oa_ok else "FAIL",
            "duration_ms": round((time.perf_counter() - oa_t0) * 1000.0, 2),
            "details": {
                "openapi_version": oa_metrics.get("openapi_version"),
                "path_count": oa_metrics.get("path_count"),
                "operation_count": oa_metrics.get("operation_count"),
                "unresolved_refs": oa_metrics.get("unresolved_refs"),
            },
        }
    )

    # 3. Validate example YAML manifests using compiled cobordum binary
    ex_t0 = time.perf_counter()
    examples_validated: List[Dict[str, Any]] = []
    ex_ok = True
    for rel_file, expected_kind in EXPECTED_EXAMPLES.items():
        fpath = root / rel_file
        rc, out, err, dur = run_cmd([args.cobordum_bin, "validate", "--json", str(fpath)], cwd=root)
        if rc != 0:
            ex_ok = False
            errors.append(f"cobordum validate failed for {rel_file} (rc={rc}): {(err or out).strip()[:400]}")
            continue
        try:
            data = json.loads(out)
        except json.JSONDecodeError as exc:
            ex_ok = False
            errors.append(f"Invalid JSON from cobordum validate on {rel_file}: {exc}")
            continue
        is_valid = bool(data.get("valid") is True and data.get("kind") == expected_kind)
        digest_hash = str(data.get("effective_definition_hash") or data.get("effective_hash") or "")
        if not is_valid or not digest_hash:
            ex_ok = False
            errors.append(f"Unexpected validate output for {rel_file}: {data}")
        examples_validated.append(
            {
                "file": rel_file,
                "kind": data.get("kind"),
                "valid": is_valid,
                "hash": digest_hash,
                "duration_ms": dur,
            }
        )
        if fpath.is_file():
            artifacts.append(make_artifact_record(root, fpath))
        elif (fpath / "factory.yaml").is_file():
            artifacts.append(make_artifact_record(root, fpath / "factory.yaml"))

    checks.append(
        {
            "id": "examples_manifest_validation",
            "status": "PASS" if ex_ok and len(examples_validated) == len(EXPECTED_EXAMPLES) else "FAIL",
            "duration_ms": round((time.perf_counter() - ex_t0) * 1000.0, 2),
            "details": {"count": len(examples_validated)},
        }
    )

    metrics = {
        "kustomize_overlays": overlay_metrics,
        "openapi": oa_metrics,
        "examples_validated": examples_validated,
    }

    envelope = build_suite_envelope(
        suite="infra-contracts",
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
        f"[infra-contracts] status={envelope['status']} overlays={len(overlay_metrics)} "
        f"openapi_ops={oa_metrics.get('operation_count')} examples={len(examples_validated)}"
    )
    return 0 if envelope["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
