#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${ROOT_DIR}"

# Do not let tests or migrations inherit deployment credentials.
POSTGRES_TEST_URL="${COBORDUM_EVIDENCE_POSTGRES_URL:-}"
for var in "${!COBORDUM_@}"; do
  unset "$var"
done
if [[ -n "${POSTGRES_TEST_URL}" && "${POSTGRES_TEST_URL}" != postgres://* && "${POSTGRES_TEST_URL}" != postgresql://* ]]; then
  echo "ERROR: COBORDUM_EVIDENCE_POSTGRES_URL must point to a disposable PostgreSQL database" >&2
  exit 1
fi

TARGET_DIR="$(cargo metadata --locked --format-version 1 --no-deps | python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')"
mkdir -p "${TARGET_DIR}"
EVIDENCE_DEST="${TARGET_DIR}/evidence"
EVIDENCE_DIR="$(mktemp -d "${TARGET_DIR}/evidence.run.XXXXXXXX")"
SUITES_DIR="${EVIDENCE_DIR}/suites"
mkdir -p "${SUITES_DIR}" "${EVIDENCE_DIR}/sbom" "${EVIDENCE_DIR}/extras"
echo "Collecting evidence in ${EVIDENCE_DIR}"

GIT_SHA="$(git rev-parse HEAD 2>/dev/null || echo 0000000000000000000000000000000000000000)"
GIT_REF="$(git symbolic-ref -q HEAD 2>/dev/null || echo refs/heads/detached)"
HOST_TARGET="$(rustc -vV | awk '/^host:/ {print $2}')"

# Report only the state, never paths or file contents. A dirty checkout can
# include new modules that cannot be reconstructed from the base commit.
local_checkout_state() {
  local head changes
  if ! head="$(git rev-parse HEAD 2>/dev/null)" ||
     ! changes="$(git status --porcelain --untracked-files=normal --ignore-submodules=none 2>/dev/null)"; then
    echo unknown
  elif [[ "${head}" != "${GIT_SHA}" || -n "${changes}" ]]; then
    echo modified
  else
    echo clean
  fi
}
CHECKOUT="$(local_checkout_state)"
echo "=== Cobordum Local Evidence Suite (target=${HOST_TARGET}, sha=${GIT_SHA:0:12}, checkout=${CHECKOUT}) ==="

# Build binaries once so infra-contracts & host binary smoke reuse them
cargo build --locked --bin cobordum --bin cobordum-daemon

BIN_EXT=""
if [[ "${HOST_TARGET}" == *windows* ]]; then
  BIN_EXT=".exe"
fi
COBORDUM_BIN="${TARGET_DIR}/debug/cobordum${BIN_EXT}"
DAEMON_BIN="${TARGET_DIR}/debug/cobordum-daemon${BIN_EXT}"

# Collect all suites so SUMMARY.md captures every diagnostic; track collector failures fail-closed!
COLLECTOR_FAILED=0

python3 scripts/ci/collect_rust_quality.py \
  --output "${SUITES_DIR}/rust-quality.json" \
  --git-sha "${GIT_SHA}" --git-ref "${GIT_REF}" || COLLECTOR_FAILED=1

COBORDUM_PROOF_OUTPUT="${EVIDENCE_DIR}/extras/evidence.json" python3 scripts/ci/collect_formal_proofs.py \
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

if [[ -n "${POSTGRES_TEST_URL}" ]]; then
  COBORDUM_TEST_POSTGRES_URL="${POSTGRES_TEST_URL}" COBORDUM_DATABASE_URL="${POSTGRES_TEST_URL}" \
    python3 scripts/ci/collect_postgres_integration.py --with-pool-tests \
    --output "${SUITES_DIR}/postgres-integration.json" \
    --cobordum-bin "${COBORDUM_BIN}" \
    --git-sha "${GIT_SHA}" --git-ref "${GIT_REF}" || COLLECTOR_FAILED=1
fi

if [[ "${CHECKOUT}" == clean ]]; then
  CHECKOUT="$(local_checkout_state)"
fi
python3 scripts/ci/collect_evidence.py \
  --input-dir "${SUITES_DIR}" \
  --output-manifest "${EVIDENCE_DIR}/evidence-manifest.json" \
  --mode local \
  --local-checkout "${CHECKOUT}" \
  --expected-binary-targets "${HOST_TARGET}" \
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

# Preserve earlier evidence (including any local additions) until the new run passes.
if [[ -e "${EVIDENCE_DEST}" || -L "${EVIDENCE_DEST}" ]]; then
  PREVIOUS_DIR="$(mktemp -d "${TARGET_DIR}/evidence.previous.XXXXXXXX")"
  mv "${EVIDENCE_DEST}" "${PREVIOUS_DIR}/evidence"
  echo "Earlier evidence retained in ${PREVIOUS_DIR}/evidence"
fi
mv "${EVIDENCE_DIR}" "${EVIDENCE_DEST}"
echo "Verified bundle published in ${EVIDENCE_DEST}"
