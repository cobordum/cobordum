#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${ROOT_DIR}"

EVIDENCE_DIR="${ROOT_DIR}/target/evidence"
SUITES_DIR="${EVIDENCE_DIR}/suites"
rm -rf "${EVIDENCE_DIR}"
mkdir -p "${SUITES_DIR}" "${EVIDENCE_DIR}/sbom"

GIT_SHA="$(git rev-parse HEAD 2>/dev/null || echo 0000000000000000000000000000000000000000)"
GIT_REF="$(git symbolic-ref -q HEAD 2>/dev/null || echo refs/heads/detached)"
HOST_TARGET="$(rustc -vV | awk '/^host:/ {print $2}')"

echo "=== Cobordum Local Evidence Suite (target=${HOST_TARGET}, sha=${GIT_SHA:0:12}) ==="

# Build binaries once so infra-contracts & host binary smoke reuse them
cargo build --locked --bin cobordum --bin cobordum-daemon

BIN_EXT=""
if [[ "${HOST_TARGET}" == *windows* ]]; then
  BIN_EXT=".exe"
fi
COBORDUM_BIN="${ROOT_DIR}/target/debug/cobordum${BIN_EXT}"
DAEMON_BIN="${ROOT_DIR}/target/debug/cobordum-daemon${BIN_EXT}"

# Collect all suites so SUMMARY.md captures every diagnostic; track collector failures fail-closed!
COLLECTOR_FAILED=0

python3 scripts/ci/collect_rust_quality.py \
  --output "${SUITES_DIR}/rust-quality.json" \
  --git-sha "${GIT_SHA}" --git-ref "${GIT_REF}" || COLLECTOR_FAILED=1

python3 scripts/ci/collect_formal_proofs.py \
  --output "${SUITES_DIR}/formal-proofs.json" \
  --git-sha "${GIT_SHA}" --git-ref "${GIT_REF}" || COLLECTOR_FAILED=1

python3 scripts/ci/collect_infra_contracts.py \
  --output "${SUITES_DIR}/infra-contracts.json" \
  --cobordum-bin "${COBORDUM_BIN}" \
  --git-sha "${GIT_SHA}" --git-ref "${GIT_REF}" || COLLECTOR_FAILED=1

python3 scripts/ci/collect_binary_smoke.py \
  --output "${SUITES_DIR}/binary-${HOST_TARGET}.json" \
  --target "${HOST_TARGET}" \
  --cobordum-bin "${COBORDUM_BIN}" \
  --daemon-bin "${DAEMON_BIN}" \
  --git-sha "${GIT_SHA}" --git-ref "${GIT_REF}" || COLLECTOR_FAILED=1

if command -v cargo-audit >/dev/null 2>&1 && command -v cargo-deny >/dev/null 2>&1; then
  python3 scripts/ci/collect_security.py \
    --output "${SUITES_DIR}/security.json" \
    --sbom-output "${EVIDENCE_DIR}/sbom/cobordum-cyclonedx.json" \
    --git-sha "${GIT_SHA}" --git-ref "${GIT_REF}" || COLLECTOR_FAILED=1
fi

if [[ "${COBORDUM_DATABASE_URL:-}" == postgres://* || "${COBORDUM_DATABASE_URL:-}" == postgresql://* ]]; then
  python3 scripts/ci/collect_postgres_integration.py \
    --output "${SUITES_DIR}/postgres-integration.json" \
    --cobordum-bin "${COBORDUM_BIN}" \
    --git-sha "${GIT_SHA}" --git-ref "${GIT_REF}" || COLLECTOR_FAILED=1
fi

python3 scripts/ci/collect_evidence.py \
  --input-dir "${SUITES_DIR}" \
  --output-manifest "${EVIDENCE_DIR}/evidence-manifest.json" \
  --mode local \
  --git-sha "${GIT_SHA}" --git-ref "${GIT_REF}"

python3 scripts/ci/render_evidence_summary.py \
  --manifest "${EVIDENCE_DIR}/evidence-manifest.json" \
  --output-md "${EVIDENCE_DIR}/SUMMARY.md"

echo ""
cat "${EVIDENCE_DIR}/SUMMARY.md"

VERIFY_FAILED=0
python3 scripts/ci/verify_evidence.py \
  --manifest "${EVIDENCE_DIR}/evidence-manifest.json" \
  --mode local \
  --expected-git-sha "${GIT_SHA}" \
  --expected-binary-targets "${HOST_TARGET}" || VERIFY_FAILED=1

if [[ "${COLLECTOR_FAILED}" -ne 0 || "${VERIFY_FAILED}" -ne 0 ]]; then
  echo "ERROR: Local evidence run failed (collector_failed=${COLLECTOR_FAILED}, verify_failed=${VERIFY_FAILED})" >&2
  exit 1
fi
