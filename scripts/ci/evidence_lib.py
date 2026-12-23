#!/usr/bin/env python3
"""Shared stdlib-only helpers for Cobordum CI/CD fail-closed evidence testing (schema v1.0.0)."""

from __future__ import annotations

import base64
import datetime
import hashlib
import json
import os
import platform
import re
import secrets
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "formal"))
from proof_inventory import unique_keys  # noqa: E402

SCHEMA_VERSION = "1.0.0"
EXPECTED_EXAMPLES = {
    "examples/agent-assistant.yaml": "agent",
    "examples/agent-multi-instance-triage.yaml": "agent",
    "examples/agent-factory-worker.yaml": "agent",
    "examples/swarm-research-review.yaml": "swarm",
    "examples/swarm-software-factory.yaml": "swarm",
    "examples/swarm-modular-factory.yaml": "swarm",
    "examples/eval-compliance.yaml": "eval",
    "examples/eval-software-factory.yaml": "eval",
    "examples/open-factory": "factory",
}
EXPECTED_WORKSPACE_CRATES = [
    "cobordum-domain",
    "cobordum-ports",
    "cobordum-app",
    "cobordum-adapters",
    "cobordum-http",
    "cobordum-cli",
    "cobordum-daemon",
]

CONTAINER_PLATFORMS = ("linux/amd64", "linux/arm64")

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
GIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

CARGO_STYLE_RE = re.compile(r"\x1b\[[0-9;]*m")
CARGO_TEST_HEADER_RE = re.compile(
    r"^\s*(?:Running\s+(?:unittests\s+)?(.+?)\s+\(.+\)|Doc-tests\s+(.+))$"
)
CARGO_TEST_RESULT_RE = re.compile(
    r"^\s*test result:\s+(ok|FAILED)\.\s+"
    r"(\d+)\s+passed;\s+(\d+)\s+failed;\s+(\d+)\s+ignored;\s+"
    r"(\d+)\s+measured;\s+(\d+)\s+filtered out;\s+finished in\s+([0-9.]+)s"
)

SECRET_PATTERNS = [
    (re.compile(r"(postgres(?:ql)?://[^:\s/]+:)([^@\s/]+)(@)"), r"\1[REDACTED]\3"),
    (re.compile(r"(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"\b(gh[psou]_[A-Za-z0-9_]{12,}|github_pat_[A-Za-z0-9_]{12,})\b"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\b(cbdm_[A-Za-z0-9_-]{8,})\b"), "[REDACTED_CBDM_TOKEN]"),
    (re.compile(r"\bcobordum_(?:pat|org|daemon|oauth)_v\d+_[A-Za-z0-9_]+"), "[REDACTED_CBDM_TOKEN]"),
    (
        re.compile(
            r"(COBORDUM_(?:PQC_SIGNING_SEED_B64|(?:LLM_)?SECRET_ENCRYPTION_KEYS|LLM_PROVIDER_KEYS_JSON|"
            r"SKILL_DOWNLOAD_SIGNING_KEY|MACHINE_TOKEN|TOKEN|EMAIL_API_KEY|OIDC_CLIENT_SECRET)=)[^\r\n]+"
        ),
        r"\1[REDACTED]",
    ),
]


def read_json(path: Path) -> Any:
    """Keep earlier and later copies of a field from supplying conflicting outcomes."""
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_keys)


def counter(record: Dict[str, Any], name: str) -> int:
    """A missing field, a Boolean or a rounded fraction must not count as zero."""
    value = record.get(name)
    return value if type(value) is int and value >= 0 else -1


def redact_secrets(text: str) -> str:
    redacted = text
    for pattern, repl in SECRET_PATTERNS:
        redacted = pattern.sub(repl, redacted)
    return redacted


def utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def container_spdx_identity(path: Path, metrics: Dict[str, Any], platform_name: str) -> Dict[str, str]:
    """Return the Syft file checksum and the OCI digest it describes, which must be this platform's manifest."""
    def has_text(value: Any) -> bool:
        return isinstance(value, str) and bool(value.strip())

    ghcr = metrics["ghcr"]
    digest, image = ghcr["digest"], ghcr["image"]
    children = ghcr["platform_digests"]
    if (
        ghcr["pushed"] is not True or not has_text(image)
        or metrics["image"] != f"{image}@{digest}"
        or not isinstance(children, dict) or set(children) != set(CONTAINER_PLATFORMS)
        or sorted(children) != sorted(ghcr["verified_platforms"])
        or not all(has_text(x) and re.fullmatch(r"sha256:[0-9a-f]{64}", x) for x in [digest, *children.values()])
        or len({digest, *children.values()}) != 3
    ):
        raise ValueError("invalid published image or platform digests")

    # Syft v1.57.2 writes its selected image manifest checksum on the
    # container package. The index has a different digest and covers no layers.
    raw = path.read_bytes()
    doc = json.loads(raw, object_pairs_hook=unique_keys)
    if (
        not isinstance(doc, dict) or doc.get("spdxVersion") != "SPDX-2.3"
        or doc.get("SPDXID") != "SPDXRef-DOCUMENT" or not has_text(doc.get("documentNamespace"))
        or not has_text(doc.get("name")) or not isinstance(doc.get("packages"), list)
    ):
        raise ValueError("expected a Syft SPDX 2.3 document")
    roots = []
    for package in doc["packages"]:
        if not isinstance(package, dict) or not has_text(package.get("name")) or not has_text(package.get("SPDXID")):
            raise ValueError("invalid SPDX package")
        if package.get("primaryPackagePurpose") == "CONTAINER":
            roots.append(package)
    if len(roots) != 1:
        raise ValueError("expected one container package in SPDX")
    checksums = [c["checksumValue"] for c in roots[0].get("checksums", []) if c["algorithm"] == "SHA256"]
    if (
        len(checksums) != 1 or not isinstance(checksums[0], str)
        or f"sha256:{checksums[0]}" != children[platform_name]
    ):
        raise ValueError(f"SPDX container checksum does not match the published {platform_name} manifest")
    return {"sha256": sha256_bytes(raw), "subject_digest": children[platform_name]}


def container_spdx_sha256(path: Path, metrics: Dict[str, Any], platform_name: str) -> str:
    """Verify the attestation target before accepting or packaging an existing measurement."""
    observed = container_spdx_identity(path, metrics, platform_name)
    recorded = metrics["spdx"]
    if set(recorded) != set(CONTAINER_PLATFORMS):
        raise ValueError("expected one recorded SPDX inventory for each platform")
    if recorded[platform_name]["subject_digest"] != observed["subject_digest"]:
        raise ValueError("SPDX subject differs from its recorded attestation target")
    return observed["sha256"]


def container_spdx_name(platform_name: str) -> str:
    return f"container-spdx-{platform_name.split('/')[1]}.json"


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(payload, indent=2, sort_keys=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(serialized)
        tmp_path.replace(path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def detect_git_metadata(root: Path, git_sha: Optional[str] = None, git_ref: Optional[str] = None) -> Tuple[str, str]:
    sha = (git_sha or os.environ.get("GITHUB_SHA") or "").strip()
    if not sha:
        try:
            sha = subprocess.check_output(
                ["git", "rev-parse", "HEAD"], cwd=root, text=True, stderr=subprocess.DEVNULL
            ).strip()
        except Exception:
            sha = "0" * 40
    ref = (git_ref or os.environ.get("GITHUB_REF") or "").strip()
    if not ref:
        try:
            ref = subprocess.check_output(
                ["git", "symbolic-ref", "-q", "HEAD"], cwd=root, text=True, stderr=subprocess.DEVNULL
            ).strip()
        except Exception:
            ref = "refs/heads/detached"
    return sha, ref


def runner_info() -> Dict[str, str]:
    return {
        "os": platform.system().lower(),
        "arch": platform.machine().lower(),
        "hostname": socket.gethostname(),
        "python_version": platform.python_version(),
    }


def make_artifact_record(root: Path, path: Path, name: Optional[str] = None) -> Dict[str, Any]:
    resolved = path.resolve()
    try:
        rel = resolved.relative_to(root.resolve()).as_posix()
    except ValueError:
        rel = resolved.name
    return {
        "name": name or rel,
        "path": rel,
        "sha256": sha256_file(resolved),
        "size_bytes": resolved.stat().st_size,
    }


def build_suite_envelope(
    *,
    suite: str,
    git_sha: str,
    git_ref: str,
    workflow_run_id: str,
    duration_ms: float,
    checks: List[Dict[str, Any]],
    metrics: Dict[str, Any],
    artifacts: List[Dict[str, Any]],
    errors: List[str],
) -> Dict[str, Any]:
    sanitized_errors = [redact_secrets(str(e)) for e in errors]
    all_checks_ok = len(checks) > 0 and all(c.get("status") == "PASS" for c in checks)
    status = "PASS" if (all_checks_ok and len(sanitized_errors) == 0) else "FAIL"
    return {
        "schema_version": SCHEMA_VERSION,
        "suite": suite,
        "status": status,
        "git_sha": git_sha,
        "git_ref": git_ref,
        "workflow_run_id": workflow_run_id,
        "generated_at_utc": utc_now_iso(),
        "duration_ms": round(duration_ms, 2),
        "runner": runner_info(),
        "checks": checks,
        "metrics": metrics,
        "artifacts": artifacts,
        "errors": sanitized_errors,
    }


def run_cmd(
    cmd: Sequence[str],
    *,
    cwd: Optional[Path] = None,
    env: Optional[Dict[str, str]] = None,
    timeout: Optional[int] = None,
    combine_output: bool = False,
) -> Tuple[int, str, str, float]:
    t0 = time.perf_counter()
    proc = subprocess.run(
        list(cmd),
        cwd=str(cwd) if cwd else None,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT if combine_output else subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return proc.returncode, proc.stdout, proc.stderr or "", elapsed_ms


def pick_free_ports(count: int = 2) -> List[int]:
    sockets: List[socket.socket] = []
    ports: List[int] = []
    try:
        for _ in range(count):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", 0))
            ports.append(s.getsockname()[1])
            sockets.append(s)
    finally:
        for s in sockets:
            s.close()
    return ports


def http_get(url: str, timeout: float = 5.0) -> Tuple[int, Dict[str, str], str]:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Refusing non-HTTP(S) URL scheme: {parsed.scheme!r}")
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            body = resp.read().decode("utf-8", errors="replace")
            return resp.status, headers, body
    except urllib.error.HTTPError as exc:
        headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        body = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
        return exc.code, headers, body


def wait_for_http_ok(url: str, timeout_s: float = 30.0) -> Tuple[bool, int, str]:
    deadline = time.monotonic() + timeout_s
    last_status = 0
    last_body = ""
    while time.monotonic() < deadline:
        try:
            status, _, body = http_get(url, timeout=2.0)
            last_status, last_body = status, body
            if status == 200:
                return True, status, body
        except Exception as exc:
            last_body = str(exc)
        time.sleep(0.25)
    return False, last_status, last_body


def generate_ci_prod_env(base_env: Optional[Dict[str, str]] = None) -> Tuple[Dict[str, str], str]:
    """Generate ephemeral production-mode PQC/KEK env vars with COBORDUM_ALLOW_INSECURE_DEV_DEFAULTS=0."""
    env = dict(os.environ if base_env is None else base_env)
    pqc_seed_b64 = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    kek_b64 = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    skill_key_b64 = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    env["COBORDUM_ALLOW_INSECURE_DEV_DEFAULTS"] = "0"
    env["COBORDUM_PQC_KEY_ID"] = "ci-pqc-sig-v1"
    env["COBORDUM_PQC_SIGNING_SEED_B64"] = pqc_seed_b64
    env["COBORDUM_SECRET_ENCRYPTION_KEYS"] = json.dumps({"ci-v1": kek_b64})
    env["COBORDUM_SECRET_ENCRYPTION_ACTIVE_KEY_ID"] = "ci-v1"
    env["COBORDUM_SKILL_DOWNLOAD_SIGNING_KEY"] = skill_key_b64
    env["COBORDUM_LOG_JSON"] = "true"
    return env, pqc_seed_b64


def parse_cargo_test_output(output: str) -> Dict[str, Any]:
    """Parse real cargo test stdout+stderr into per-target and aggregate counters."""
    targets: List[Dict[str, Any]] = []
    current_target = "default"
    total_passed = 0
    total_failed = 0
    total_ignored = 0
    total_filtered_out = 0

    for raw_line in output.splitlines():
        # Cargo can decorate headers even in captured output. Normalize only
        # styling, leaving the full target and result patterns mandatory.
        line = CARGO_STYLE_RE.sub("", raw_line)
        hm = CARGO_TEST_HEADER_RE.match(line)
        if hm:
            current_target = (hm.group(1) or f"doc-tests {hm.group(2)}").strip()
            continue
        rm = CARGO_TEST_RESULT_RE.match(line)
        if rm:
            outcome = rm.group(1)
            passed = int(rm.group(2))
            failed = int(rm.group(3))
            ignored = int(rm.group(4))
            filtered = int(rm.group(6))
            dur_s = float(rm.group(7))
            targets.append(
                {
                    "name": current_target,
                    "outcome": outcome,
                    "passed": passed,
                    "failed": failed,
                    "ignored": ignored,
                    "filtered_out": filtered,
                    "duration_s": dur_s,
                }
            )
            total_passed += passed
            total_failed += failed
            total_ignored += ignored
            total_filtered_out += filtered
            current_target = "default"

    return {
        "targets": targets,
        "passed": total_passed,
        "failed": total_failed,
        "ignored": total_ignored,
        "filtered_out": total_filtered_out,
    }


def is_static_elf_binary(binary_path: Path) -> Tuple[bool, str]:
    """Pure-Python ELF64/ELF32 static linkage check supporting both non-PIE static and static-PIE binaries.

    Verifies:
      1. Zero PT_INTERP (3) dynamic linker segment.
      2. If PT_DYNAMIC (2) is present (e.g. static-PIE self-relocation), parses Elf64_Dyn/Elf32_Dyn
         and rejects any DT_NEEDED (1) shared-library dependency.
    """
    with binary_path.open("rb") as fh:
        hdr = fh.read(64)
        if len(hdr) < 52 or hdr[:4] != b"\x7fELF":
            return False, "not an ELF binary"
        ei_class = hdr[4]
        ei_data = hdr[5]
        endian = "<" if ei_data == 1 else ">"
        if ei_class == 2:
            if len(hdr) < 64:
                return False, "truncated ELF64 header"
            e_phoff = struct.unpack(f"{endian}Q", hdr[32:40])[0]
            e_phentsize, e_phnum = struct.unpack(f"{endian}HH", hdr[54:58])
        elif ei_class == 1:
            e_phoff = struct.unpack(f"{endian}I", hdr[28:32])[0]
            e_phentsize, e_phnum = struct.unpack(f"{endian}HH", hdr[42:46])
        else:
            return False, f"unsupported ELF class {ei_class}"

        if e_phnum == 0 or e_phentsize < (40 if ei_class == 2 else 20):
            return False, "missing or invalid ELF program headers"

        dynamic_segments: List[Tuple[int, int]] = []
        fh.seek(e_phoff)
        for _ in range(e_phnum):
            ph = fh.read(e_phentsize)
            if len(ph) < (40 if ei_class == 2 else 20):
                return False, "truncated program header"
            p_type = struct.unpack(f"{endian}I", ph[:4])[0]
            if p_type == 3:  # PT_INTERP
                return False, "ELF contains PT_INTERP dynamic linker"
            if p_type == 2:  # PT_DYNAMIC
                if ei_class == 2:
                    p_offset = struct.unpack(f"{endian}Q", ph[8:16])[0]
                    p_filesz = struct.unpack(f"{endian}Q", ph[32:40])[0]
                else:
                    p_offset = struct.unpack(f"{endian}I", ph[4:8])[0]
                    p_filesz = struct.unpack(f"{endian}I", ph[16:20])[0]
                dynamic_segments.append((p_offset, p_filesz))

        dyn_entry_size = 16 if ei_class == 2 else 8
        dyn_fmt = f"{endian}qQ" if ei_class == 2 else f"{endian}iI"
        for p_offset, p_filesz in dynamic_segments:
            fh.seek(p_offset)
            dyn_bytes = fh.read(p_filesz)
            for off in range(0, len(dyn_bytes) - dyn_entry_size + 1, dyn_entry_size):
                d_tag, _ = struct.unpack_from(dyn_fmt, dyn_bytes, off)
                if d_tag == 0:  # DT_NULL
                    break
                if d_tag == 1:  # DT_NEEDED
                    return False, "ELF PT_DYNAMIC contains DT_NEEDED shared library dependency"

    if dynamic_segments:
        return True, "static-PIE ELF (no PT_INTERP, 0 DT_NEEDED)"
    return True, "static ELF (no PT_INTERP, no PT_DYNAMIC)"


# Release targets that their build machine cannot run. The gate asks for static checks instead.
UNEXECUTED_TARGETS = ("aarch64-apple-darwin",)
MACOS_ARM64_MINIMUM = (11, 0)


def check_macos_arm64_binary(binary_path: Path) -> Tuple[bool, str]:
    """Check the CPU type, oldest macOS version and libraries of a Mach-O executable that cannot run here.

    The presence of a code signature is checked too, because Apple silicon kills unsigned programs. Its
    validity needs `codesign`.
    """
    data = binary_path.read_bytes()
    if len(data) < 32 or data[:4] != b"\xcf\xfa\xed\xfe":
        return False, "not a 64-bit Mach-O binary"
    cpu, _, file_type, command_count, commands_size = struct.unpack_from("<5I", data, 4)
    if cpu != 0x0100000C:  # CPU_TYPE_ARM64
        return False, f"CPU type {cpu:#x} is not arm64"
    if file_type != 2:  # MH_EXECUTE
        return False, f"Mach-O file type {file_type} is not an executable"
    offset, end = 32, 32 + commands_size
    if end > len(data):
        return False, "truncated load commands"
    minimum: Optional[Tuple[int, int]] = None
    signed = False
    for _ in range(command_count):
        if offset + 8 > end:
            return False, "truncated load commands"
        command, size = struct.unpack_from("<2I", data, offset)
        if size < 8 or offset + size > end:
            return False, "invalid load command size"
        if command == 0x32 and size >= 16:  # LC_BUILD_VERSION
            platform, version = struct.unpack_from("<2I", data, offset + 8)
            if platform != 1:  # PLATFORM_MACOS
                return False, f"platform {platform} is not macOS"
            minimum = (version >> 16, (version >> 8) & 0xFF)
        elif command == 0x1D:  # LC_CODE_SIGNATURE
            signed = True
        elif command in (0x0C, 0x80000018, 0x8000001F, 0x80000023) and size >= 24:  # LC_*_DYLIB
            start = struct.unpack_from("<I", data, offset + 8)[0]
            library = data[offset + start:offset + size].split(b"\0", 1)[0].decode("utf-8", "replace")
            if not library.startswith(("/usr/lib/", "/System/Library/")):
                return False, f"needs a library that macOS does not have: {library!r}"
        offset += size
    if minimum != MACOS_ARM64_MINIMUM:
        return False, f"oldest macOS version is {minimum}, expected {MACOS_ARM64_MINIMUM}"
    if not signed:
        return False, "no code signature"
    return True, f"arm64 executable for macOS {minimum[0]}.{minimum[1]} with system libraries only"


def strip_rust_comments_and_strings(src: str) -> str:
    """Strip Rust comments, string/raw-string/C-string literals, and char literals while preserving line count."""
    out: List[str] = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        # Line comment
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            continue
        # Block comment (supports Rust nesting)
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if src[i] == "\n":
                        out.append("\n")
                    i += 1
            continue
        # Raw string literal: r"...", r#"..."#, br#"..."#, cr#"..."#
        raw_prefix_len = 0
        if ch == "r":
            raw_prefix_len = 1
        elif ch in ("b", "c") and i + 1 < n and src[i + 1] == "r":
            raw_prefix_len = 2
        if raw_prefix_len:
            j = i + raw_prefix_len
            hashes = 0
            while j < n and src[j] == "#":
                hashes += 1
                j += 1
            if j < n and src[j] == '"':
                j += 1
                end_seq = '"' + ("#" * hashes)
                end_idx = src.find(end_seq, j)
                if end_idx == -1:
                    out.append("\n" * src[j:].count("\n"))
                    break
                out.append(" " + ("\n" * src[j:end_idx].count("\n")))
                i = end_idx + len(end_seq)
                continue
        # Byte/char literal ('"', '\'', '\\', '\x7f', '\u{1234}', 'a') without eating lifetimes ('a, 'static)
        if ch == "'" or (ch == "b" and i + 1 < n and src[i + 1] == "'"):
            q = i + (1 if ch == "b" else 0)
            if q + 1 < n and src[q + 1] == "\\":
                # Escape sequence char literal
                k = q + 2
                while k < n and src[k] not in ("'", "\n"):
                    k += 1
                if k < n and src[k] == "'":
                    out.append(" ")
                    i = k + 1
                    continue
            elif q + 2 < n and src[q + 1] != "\n" and src[q + 2] == "'":
                out.append(" ")
                i = q + 3
                continue
        # Standard string literal ("...", b"...", c"...")
        if ch == '"' or (ch in ("b", "c") and i + 1 < n and src[i + 1] == '"'):
            i += 2 if ch in ("b", "c") else 1
            while i < n:
                if src[i] == "\\":
                    if i + 1 < n and src[i + 1] == "\n":
                        out.append("\n")
                    i += 2
                    continue
                if src[i] == '"':
                    i += 1
                    break
                if src[i] == "\n":
                    out.append("\n")
                i += 1
            out.append(" ")
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def check_unsafe_code_forbid(root: Path) -> Tuple[bool, Dict[str, Any], List[str]]:
    """Verify workspace unsafe_code = 'forbid' policy and 0 unsafe occurrences across crates/**/*.rs."""
    errors: List[str] = []
    root_toml = (root / "Cargo.toml").read_text(encoding="utf-8")
    has_root_forbid = bool(re.search(r'unsafe_code\s*=\s*"forbid"', root_toml))
    if not has_root_forbid:
        errors.append('Root Cargo.toml missing unsafe_code = "forbid"')

    crates_checked: List[str] = []
    for crate_name in EXPECTED_WORKSPACE_CRATES:
        ctoml = root / "crates" / crate_name / "Cargo.toml"
        if not ctoml.is_file():
            errors.append(f"Missing crate Cargo.toml: {ctoml}")
            continue
        text = ctoml.read_text(encoding="utf-8")
        if not re.search(r"\[lints\]\s*workspace\s*=\s*true", text, re.MULTILINE):
            errors.append(f"Crate {crate_name} does not inherit [lints] workspace = true")
        elif re.search(r"unsafe_code\s*=", text):
            errors.append(f"Crate {crate_name} overrides unsafe_code lint")
        else:
            crates_checked.append(crate_name)

    unsafe_hits: List[str] = []
    unsafe_kw_re = re.compile(r"\bunsafe\b")
    allow_unsafe_re = re.compile(r"allow\s*\(\s*unsafe_code\s*\)")
    for rs_file in sorted((root / "crates").rglob("*.rs")):
        raw = rs_file.read_text(encoding="utf-8")
        cleaned = strip_rust_comments_and_strings(raw)
        for lineno, line in enumerate(cleaned.splitlines(), start=1):
            if unsafe_kw_re.search(line) or allow_unsafe_re.search(line):
                rel = rs_file.relative_to(root).as_posix()
                unsafe_hits.append(f"{rel}:{lineno}")

    if unsafe_hits:
        errors.append(f"Found unsafe occurrences: {', '.join(unsafe_hits[:10])}")

    metrics = {
        "root_forbid_present": has_root_forbid,
        "unsafe_code_forbid_crates": len(crates_checked),
        "unsafe_occurrences_found": len(unsafe_hits),
        "unsafe_locations": unsafe_hits[:20],
    }
    return len(errors) == 0, metrics, errors


def validate_openapi_yaml(spec_path: Path) -> Tuple[bool, Dict[str, Any], List[str]]:
    """Pure-stdlib structural validator for OpenAPI 3.x YAML specifications."""
    errors: List[str] = []
    text = spec_path.read_text(encoding="utf-8")
    lines = text.splitlines()

    tab_lines = [idx for idx, ln in enumerate(lines, start=1) if ln.startswith("\t") or re.match(r"^ +\t", ln)]
    if tab_lines:
        errors.append(f"Tab indentation detected at lines: {tab_lines[:5]}")

    openapi_ver = ""
    info_title = ""
    info_version = ""
    in_info = False
    in_paths = False
    in_components = False
    current_comp_section = ""
    current_path = ""

    paths_seen: set[str] = set()
    duplicate_paths: List[str] = []
    operation_count = 0
    component_defs: Dict[str, set[str]] = {}
    local_refs: set[str] = set()

    http_methods = {"get", "post", "put", "patch", "delete", "head", "options", "trace"}
    ref_re = re.compile(r"""\$ref:\s*['"]?(#/components/([A-Za-z0-9_]+)/([^'"\s#]+))['"]?""")

    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        for m in ref_re.finditer(line):
            local_refs.add(f"{m.group(2)}/{m.group(3)}")

        indent = len(line) - len(line.lstrip(" "))
        if indent == 0:
            in_info = stripped == "info:"
            in_paths = stripped == "paths:"
            in_components = stripped == "components:"
            current_comp_section = ""
            current_path = ""
            m_ver = re.match(r"""^openapi:\s*['"]?([0-9]+\.[0-9]+(?:\.[0-9]+)?)['"]?$""", stripped)
            if m_ver:
                openapi_ver = m_ver.group(1)
            continue

        if in_info and indent == 2:
            if stripped.startswith("title:"):
                info_title = stripped.split(":", 1)[1].strip().strip("'\"")
            elif stripped.startswith("version:"):
                info_version = stripped.split(":", 1)[1].strip().strip("'\"")
        elif in_paths:
            if indent == 2 and stripped.endswith(":"):
                key = stripped[:-1].strip().strip("'\"")
                if key.startswith("/"):
                    if key in paths_seen:
                        duplicate_paths.append(key)
                    paths_seen.add(key)
                    current_path = key
            elif indent == 4 and current_path and stripped.endswith(":"):
                method = stripped[:-1].strip().lower()
                if method in http_methods:
                    operation_count += 1
        elif in_components:
            if indent == 2 and stripped.endswith(":"):
                current_comp_section = stripped[:-1].strip().strip("'\"")
                component_defs.setdefault(current_comp_section, set())
            elif indent == 4 and current_comp_section and stripped.endswith(":"):
                comp_name = stripped[:-1].strip().strip("'\"")
                component_defs.setdefault(current_comp_section, set()).add(comp_name)

    if not openapi_ver.startswith("3."):
        errors.append(f"Missing or unsupported OpenAPI 3.x header (found: '{openapi_ver}')")
    if not info_title:
        errors.append("Missing info.title in OpenAPI spec")
    if not info_version:
        errors.append("Missing info.version in OpenAPI spec")
    if duplicate_paths:
        errors.append(f"Duplicate paths in OpenAPI spec: {duplicate_paths[:5]}")

    unresolved_refs: List[str] = []
    for ref in sorted(local_refs):
        sec, name = ref.split("/", 1)
        if name not in component_defs.get(sec, set()):
            unresolved_refs.append(f"#/components/{ref}")
    if unresolved_refs:
        errors.append(f"Unresolved local $ref targets: {unresolved_refs[:10]}")

    metrics = {
        "sha256": sha256_file(spec_path),
        "openapi_version": openapi_ver,
        "info_title": info_title,
        "info_version": info_version,
        "path_count": len(paths_seen),
        "operation_count": operation_count,
        "duplicate_paths": len(duplicate_paths),
        "unresolved_refs": len(unresolved_refs),
        "component_sections": {k: len(v) for k, v in sorted(component_defs.items())},
    }
    return len(errors) == 0, metrics, errors


def generate_cyclonedx_from_cargo_lock(lock_path: Path, out_path: Path, git_sha: str) -> Dict[str, Any]:
    """Deterministic pure-Python CycloneDX 1.5 SBOM generator from Cargo.lock."""
    raw = lock_path.read_text(encoding="utf-8")
    blocks = re.split(r"(?m)^\[\[package\]\]\s*$", raw)
    components: List[Dict[str, Any]] = []

    for block in blocks[1:]:
        name_m = re.search(r'(?m)^name\s*=\s*"([^"]+)"', block)
        ver_m = re.search(r'(?m)^version\s*=\s*"([^"]+)"', block)
        if not name_m or not ver_m:
            continue
        name = name_m.group(1)
        ver = ver_m.group(1)
        src_m = re.search(r'(?m)^source\s*=\s*"([^"]+)"', block)
        chk_m = re.search(r'(?m)^checksum\s*=\s*"([^"]+)"', block)
        comp: Dict[str, Any] = {
            "type": "library",
            "name": name,
            "version": ver,
            "purl": f"pkg:cargo/{name}@{ver}",
        }
        if chk_m:
            comp["hashes"] = [{"alg": "SHA-256", "content": chk_m.group(1)}]
        if src_m:
            comp["externalReferences"] = [{"type": "distribution", "url": src_m.group(1)}]
        components.append(comp)

    components.sort(key=lambda c: (c["name"], c["version"]))
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": utc_now_iso(),
            "component": {
                "type": "application",
                "name": "cobordum",
                "version": git_sha[:12],
            },
        },
        "components": components,
    }
    write_json(out_path, sbom)
    return {
        "path": str(out_path),
        "sha256": sha256_file(out_path),
        "component_count": len(components),
    }


def compute_manifest_fingerprint(manifest: Dict[str, Any]) -> str:
    payload = {
        "schema_version": manifest.get("schema_version"),
        "mode": manifest.get("mode"),
        "verdict": manifest.get("verdict"),
        "git_sha": manifest.get("git_sha"),
        "git_ref": manifest.get("git_ref"),
        "workflow_run_id": manifest.get("workflow_run_id"),
        "generated_at_utc": manifest.get("generated_at_utc"),
        "suite_count": manifest.get("suite_count"),
        "suites": [
            {
                "suite": s.get("suite"),
                "file": s.get("file"),
                "sha256": s.get("sha256"),
                "status": s.get("status"),
            }
            for s in sorted(manifest.get("suites", []), key=lambda x: str(x.get("suite", "")))
        ],
    }
    if "local_checkout" in manifest:
        payload["local_checkout"] = manifest["local_checkout"]
    return sha256_bytes(canonical_json_bytes(payload))


def is_safe_relative_path(base_dir: Path, rel_path: str) -> Optional[Path]:
    if not rel_path or rel_path.startswith("/") or rel_path.startswith("\\") or ".." in Path(rel_path).parts:
        return None
    resolved_base = base_dir.resolve()
    candidate = (resolved_base / rel_path).resolve()
    try:
        candidate.relative_to(resolved_base)
    except ValueError:
        return None
    return candidate
