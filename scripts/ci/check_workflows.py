#!/usr/bin/env python3
"""Static security & reliability linter for GitHub Actions workflows, composite actions, and Dockerfile."""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import List

EXTERNAL_USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)")
SHA_PIN_RE = re.compile(r"^[^@]+@[0-9a-f]{40}$")
IMAGE_DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
EXPR_RE = re.compile(r"\$\{\{")
# A workflow may tag only a candidate index. promote_tags.py applies release tags after the evidence gate.
CANDIDATE_RE = re.compile(
    r'docker buildx imagetools create -t "\$\{IMAGE\}:candidate-[^"\s]+"( "\$\{IMAGE\}@[^"\s]+")+'
)


def check_workflows(root: Path) -> List[str]:
    errors: List[str] = []
    wf_dir = root / ".github" / "workflows"
    actions_dir = root / ".github" / "actions"

    yaml_files: List[Path] = []
    if wf_dir.is_dir():
        yaml_files.extend(sorted(wf_dir.glob("*.yml")))
        yaml_files.extend(sorted(wf_dir.glob("*.yaml")))
    if actions_dir.is_dir():
        yaml_files.extend(sorted(actions_dir.rglob("action.yml")))
        yaml_files.extend(sorted(actions_dir.rglob("action.yaml")))

    if not yaml_files:
        return ["No GitHub Actions workflow or action YAML files found under .github/"]

    for path in yaml_files:
        rel = path.relative_to(root).as_posix()
        text = path.read_text(encoding="utf-8")
        lines = text.splitlines()
        is_workflow = path.parent == wf_dir

        if "\t" in text:
            errors.append(f"{rel}: contains tab characters (invalid YAML indentation)")

        if is_workflow:
            if re.search(r"(?m)^\s*pull_request_target\s*:", text):
                errors.append(f"{rel}: forbids dangerous pull_request_target trigger")
            if re.search(r"(?m)^\s*workflow_run\s*:", text):
                errors.append(f"{rel}: forbids dangerous workflow_run trigger")
            if not re.search(r"(?m)^permissions:\s*\{\s*\}\s*$", text):
                errors.append(f"{rel}: missing top-level 'permissions: {{}}' least-privilege declaration")

        in_run_block = False
        run_indent = 0
        # Track jobs calling reusable workflows to verify explicit job-level permissions
        in_jobs = False
        current_job = ""
        current_job_has_perms = False
        current_job_calls_reusable = False
        current_job_needs = ""
        current_job_condition = False
        current_job_promotes = False

        def flush_job() -> None:
            if current_job_promotes and (
                current_job_condition or not re.search(r"\bcd-evidence-gate\b", current_job_needs)
            ):
                errors.append(
                    f"{rel}: job '{current_job}' must promote release tags only after cd-evidence-gate, without a job-level if:"
                )
            if is_workflow and current_job and current_job_calls_reusable and not current_job_has_perms:
                errors.append(
                    f"{rel}: job '{current_job}' calls a reusable workflow under top-level permissions:{{}} "
                    f"without declaring explicit job-level permissions:"
                )

        # Track actions/checkout steps to verify persist-credentials: false
        in_checkout_step = False
        checkout_indent = 0
        checkout_line = 0
        checkout_has_persist_false = False

        def flush_checkout() -> None:
            if in_checkout_step and not checkout_has_persist_false:
                errors.append(f"{rel}:{checkout_line}: actions/checkout must set 'persist-credentials: false'")

        for lineno, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue

            indent = len(line) - len(line.lstrip(" "))

            # Track job boundaries in workflows
            if is_workflow:
                if indent == 0:
                    flush_job()
                    in_jobs = stripped == "jobs:"
                    current_job = ""
                    current_job_has_perms = False
                    current_job_calls_reusable = False
                    current_job_needs, current_job_condition, current_job_promotes = "", False, False
                elif in_jobs and indent == 2 and stripped.endswith(":"):
                    flush_job()
                    current_job = stripped[:-1].strip()
                    current_job_has_perms = False
                    current_job_calls_reusable = False
                    current_job_needs, current_job_condition, current_job_promotes = "", False, False
                elif in_jobs and current_job and indent == 4:
                    if stripped.startswith("permissions:"):
                        current_job_has_perms = True
                    elif stripped.startswith("uses:") and "./.github/workflows/" in stripped:
                        current_job_calls_reusable = True
                    elif stripped.startswith("needs:"):
                        current_job_needs = stripped
                    elif stripped.startswith("if:"):
                        current_job_condition = True
                if "promote_tags.py" in stripped:
                    current_job_promotes = True
                if "imagetools create" in stripped and not CANDIDATE_RE.fullmatch(stripped):
                    errors.append(f"{rel}:{lineno}: imagetools create may tag only a :candidate- index")

            # Track checkout step boundaries
            if in_checkout_step:
                if indent <= checkout_indent and (stripped.startswith("- ") or not stripped.startswith("with:")):
                    if indent < checkout_indent or stripped.startswith("- "):
                        flush_checkout()
                        in_checkout_step = False
                elif re.match(r"^persist-credentials:\s*false\s*$", stripped):
                    checkout_has_persist_false = True

            # Track run: blocks (forbid ALL ${{ ... }} expressions inside run: — use env:!)
            if in_run_block:
                if indent <= run_indent:
                    in_run_block = False
                elif EXPR_RE.search(line):
                    errors.append(
                        f"{rel}:{lineno}: GitHub expression interpolated in run block (pass via env: instead)"
                    )

            m_run = re.match(r"^(\s*)(?:-\s*)?run:\s*(.*)$", line)
            if m_run:
                run_indent = len(m_run.group(1))
                rest = m_run.group(2).strip()
                if re.match(r"^[|>][+-]?\d*(?:\s+#.*)?$", rest):
                    in_run_block = True
                elif EXPR_RE.search(rest):
                    errors.append(
                        f"{rel}:{lineno}: GitHub expression interpolated in inline run (pass via env: instead)"
                    )

            # Enforce @sha256: digest pinning on container/service image lines
            m_img = re.match(r"^\s*image:\s*([^\s#]+)", line)
            if m_img and is_workflow:
                img_ref = m_img.group(1).strip("'\"")
                if not img_ref.startswith("${{") and not IMAGE_DIGEST_RE.search(img_ref):
                    errors.append(f"{rel}:{lineno}: container/service image must be @sha256: digest-pinned: {img_ref}")

            # Enforce 40-char SHA pinning on all external uses:
            m_uses = EXTERNAL_USES_RE.match(line)
            if m_uses:
                ref = m_uses.group(1).strip("'\"")
                if ref.startswith("actions/checkout@"):
                    flush_checkout()
                    in_checkout_step = True
                    checkout_indent = indent
                    checkout_line = lineno
                    checkout_has_persist_false = False
                if ref.startswith("./"):
                    local_target = root / ref.removeprefix("./")
                    if not local_target.exists():
                        errors.append(f"{rel}:{lineno}: local uses target does not exist: {ref}")
                elif ref.startswith("docker://"):
                    if "@sha256:" not in ref:
                        errors.append(f"{rel}:{lineno}: docker:// uses must be digest-pinned: {ref}")
                else:
                    if not SHA_PIN_RE.match(ref):
                        errors.append(f"{rel}:{lineno}: external action must be pinned to 40-char commit SHA: {ref}")

        flush_checkout()
        flush_job()

    # Check Dockerfile base image digest pinning when Dockerfile exists
    dockerfile = root / "Dockerfile"
    if dockerfile.is_file():
        df_lines = dockerfile.read_text(encoding="utf-8").splitlines()
        arg_imgs: dict[str, str] = {}
        for lineno, line in enumerate(df_lines, start=1):
            s = line.strip()
            m_arg = re.match(r"^ARG\s+([A-Za-z0-9_]+)=(.+)$", s)
            if m_arg:
                arg_imgs[m_arg.group(1)] = m_arg.group(2).strip().strip("'\"")
            m_from = re.match(r"^FROM\s+(?:--platform=\S+\s+)?(\S+)", s, re.IGNORECASE)
            if m_from:
                base = m_from.group(1)
                if base.startswith("${") and base.endswith("}"):
                    var_name = base[2:-1]
                    resolved = arg_imgs.get(var_name, "")
                    if not IMAGE_DIGEST_RE.search(resolved):
                        errors.append(f"Dockerfile:{lineno}: ARG {var_name} base image must be @sha256: digest-pinned")
                elif not IMAGE_DIGEST_RE.search(base):
                    errors.append(f"Dockerfile:{lineno}: FROM base image must be @sha256: digest-pinned: {base}")

    return errors


def main() -> int:
    root = Path(__file__).resolve().parents[2]
    errors = check_workflows(root)
    if errors:
        print(f"WORKFLOW HYGIENE FAILED ({len(errors)} issue(s)):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1
    print(
        "WORKFLOW HYGIENE PASSED (all actions SHA-pinned, persist-credentials=false, "
        "least-privilege permissions, zero run interpolation, digest-pinned images)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
