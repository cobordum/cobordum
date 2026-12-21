# Formal Verification & Fail-Closed CI/CD Evidence

This document describes Cobordum's two complementary assurance layers:
1. **Formal Verification**: **67 machine-checked Z3 SMT-LIB2 theorems** across **9 proof files** (`formal/proof_01`–`proof_09`), proving safety, isolation, non-interference, and termination invariants mathematically over Cobordum's core state machines, multi-agent swarms, Open Factory Spec v0.2.0 compiler/runtime, and policies.
2. **Fail-Closed CI/CD & Tamper-Evident Evidence**: A Python-stdlib-only verification harness (`scripts/ci/*`) and least-privilege GitHub Actions pipeline (`.github/workflows/*`) that aggregates SHA-256-fingerprinted JSON evidence suites across code quality, formal proofs, Kubernetes/OpenAPI contracts, PostgreSQL 17 integration, multi-OS binaries, native multi-arch distroless containers, SBOMs, and SLSA attestations.

Related documentation:
- [Documentation Index](../README.md) · [Project Overview](../../README.md)
- [Getting Started](../getting-started.md) · [Multiple Installations, Tenants & Machines](../multi-installation.md) · [Building Software Factories](../software-factories.md)
- [System Architecture](./architecture.md) · [Security & Dual-Sandbox Design](./security-and-dual-sandbox.md)

---

## 1. Z3 Formal Verification Suite (9 Files, 67 Theorems)

Every proof file under `formal/` uses SMT-LIB2 `(set-logic ALL)` and encodes negated safety/liveness properties: Z3 returning **`unsat`** proves that **zero counterexamples exist** across the entire modeled domain. To prevent vacuous axiom systems, both `formal/proof_08_swarm_multiagent.smt2` (`8h_swarm_axioms_nontrivial_reachability`) and `formal/proof_09_open_factory.smt2` (`9l_ofs_axioms_nontrivial_reachability`) include explicit non-vacuity and reachability sanity checks refuting denial of concrete valid configurations.

### Execution & Integrity Harness (`./formal/run_proofs.sh` & `formal/evidence.json`)

Running `./formal/run_proofs.sh` (or `make proofs`) executes Z3 against all 9 proof files and emits `formal/evidence.json` (`schema_version: "1.0.0"`):
- Computes the exact SHA-256 digest of each `.smt2` source file.
- Counts every non-comment `(check-sat)` invocation in the SMT-LIB2 source and asserts `unsat_count == expected_check_sats > 0`, `sat_count == 0`, `unknown_count == 0`, `error_count == 0`, empty `stderr`, and zero unexpected output lines.
- Verified with Z3 (`67/67 unsat` in ~86 ms total; see `formal/evidence.json` and CI check `formal-proofs`).

### Complete Breakdown of All 9 Proof Files & 67 Theorems

#### Proof 1 — Agent Execution State Machine (`formal/proof_01_state_machine.smt2`, 8 theorems)

Models `crates/cobordum-domain/src/execution.rs` (`SelectNext`, `ToolCallState`, cancellation watermarks):

| Theorem ID | Verified Invariant (`unsat`) |
|---|---|
| `1a_determinism` | `SelectNext` is deterministic: identical `ExecutionView` inputs never yield distinct `WorkKind`s. |
| `1a_totality` | `SelectNext` is total: every valid state view maps to a defined `WorkKind`. |
| `1b_mutual_exclusion_base` | Initial state satisfies `!(pending_tool_output && pending_output_limit)`. |
| `1b_mutual_exclusion_inductive` | All state transitions preserve `!(pending_tool_output && pending_output_limit)`. |
| `1c_priority_dominance` | An active incomplete `ToolBatch` strictly preempts `Steering` input admission and all Model candidates 1..7. |
| `1d_crash_recovery_non_reexecution` | Completed or lease-reaped tool calls can never transition back to `Ready` or `Running`. |
| `1e_stop_sequence_monotonic` | `stop_sequence` is monotonically non-decreasing across all transitions. |
| `1e_canceled_batch_never_reselected` | Once `EvCancel` advances `stop_sequence > batch_seq`, the canceled tool batch is never reselected. |

#### Proof 2 — Dual-Sandbox Contract Broker & Taint Containment (`formal/proof_02_dual_sandbox.smt2`, 6 theorems)

Models `crates/cobordum-domain/src/sandbox_contract.rs` and `crates/cobordum-app/src/contract_broker.rs`:

| Theorem ID | Verified Invariant (`unsat`) |
|---|---|
| `2a_grant_necessity` | `ExecSandbox` cannot execute any tool without a valid, unexpired, contract- and intent-bound `ExecutionGrant`. |
| `2b_secret_non_interference` | `exec_only` secrets never appear in `LlmSandbox` context or delivered `ExecutionResult`. |
| `2b_no_unredacted_delivery` | An unredacted `ExecutionResult` containing an `exec_only` secret can never reach `LlmSandbox`. |
| `2c_taint_containment_broker` | An `Untrusted` privileged intent cannot obtain an `ExecutionGrant` without `HumanApproved`. |
| `2c_taint_containment_end_to_end` | Under unforgeable broker signatures, an `Untrusted` unapproved privileged intent can never execute. |
| `2d_sandbox_separation` | Strict zone isolation (`LlmSandbox` has `!exec` & `!exec_secrets`; `ExecSandbox` has `!llm_keys`; no dual-privilege zone exists). |

#### Proof 3 — Multi-Tenant RBAC & Action Implication DAG (`formal/proof_03_rbac_tenancy.smt2`, 6 theorems)

Models `crates/cobordum-domain/src/rbac.rs`:

| Theorem ID | Verified Invariant (`unsat`) |
|---|---|
| `3a_cross_tenant_isolation` | Membership only in `org_A` can never authorize any action in `org_B != org_A`. |
| `3b_api_key_non_owner` | An `OrgApiKey` principal can never satisfy `org.own` (`Action::OrgOwn`). |
| `3c_member_default_deny` | An org `Member` without explicit `project_membership` holds zero project actions. |
| `3d_last_owner_preservation` | When `owner_count == 1`, no transition can demote or remove the last owner. |
| `3d_owner_count_inductive` | Every valid membership transition inductively preserves `owner_count >= 1`. |
| `3e_dag_non_escalation` | Lower actions never transitively imply privileged actions in the `action_implies` DAG. |

#### Proof 4 — Tool Permission Lattice (`formal/proof_04_permissions.smt2`, 6 theorems)

Models `crates/cobordum-domain/src/permission.rs` (`AlwaysDeny > AlwaysAsk > AlwaysAllow`):

| Theorem ID | Verified Invariant (`unsat`) |
|---|---|
| `4a_deny_dominance_direct` | An `AlwaysDeny` tool can never reach `Ready` or `Running` regardless of caller or human approval. |
| `4a_deny_dominance_lattice` | Any `AlwaysDeny` layer in org/project/tool policy composition blocks `Ready` and `Running`. |
| `4b_ask_necessity` | An `AlwaysAsk` tool can only reach `Ready`/`Running` with resolved permission interaction option `0` (Allow). |
| `4c_caller_program_no_bypass` | `caller = program` (`cobordum-daemon call`) cannot bypass `always_deny` or unapproved `always_ask`. |
| `4c_caller_equivalence` | `CallerModel` and `CallerProgram` yield identical permission state transitions. |
| `4d_lattice_monotonicity` | Policy join is associative, commutative, and monotonically non-weakening. |

#### Proof 5 — Tamper-Evident Audit Hash Chain (`formal/proof_05_audit_chain.smt2`, 5 theorems)

Models `crates/cobordum-domain/src/audit.rs`:

| Theorem ID | Verified Invariant (`unsat`) |
|---|---|
| `5a_tamper_base` | Modifying the payload at entry $k$ strictly changes entry hash $h_k$. |
| `5a_tamper_inductive_step` | Any hash divergence $h_i \ne h'_i$ propagates inductively to $h_{i+1} \ne h'_{i+1}$. |
| `5a_end_to_end_checkpoint_tamper` | Modifying any historical entry $k < 5$ invalidates the PQC checkpoint signed at tip $h_5$. |
| `5b_sequence_monotonic_induction` | Append-only rule $\text{seq}(i+1) = \text{seq}(i) + 1$ inductively implies $\text{seq}(i) < \text{seq}(i+d)$ for $d > 0$. |
| `5b_sequence_uniqueness_and_order` | Strict monotonicity guarantees zero duplicate and zero out-of-order audit entries. |

#### Proof 6 — Context Compaction Boundaries (`formal/proof_06_compaction.smt2`, 5 theorems)

Models `crates/cobordum-domain/src/compaction.rs`:

| Theorem ID | Verified Invariant (`unsat`) |
|---|---|
| `6a_cumulative_continuity` | Every valid compaction plan satisfies `start == prior_summarized_through + 1`. |
| `6a_consecutive_no_gap_no_overlap` | Consecutive compaction plans have zero gap, zero overlap, and strictly advance. |
| `6b_verbatim_opening_protection` | When `opening_requires_verbatim = true`, `end < opening_seq` always holds. |
| `6c_atomic_group_single` | No valid compaction plan splits an atomic `(tool_call, tool_result)` group. |
| `6c_atomic_groups_universal_disjoint` | Snapping before a straddled group preserves **all** disjoint atomic groups and the verbatim opening. |

#### Proof 7 — Guardrails, Bounded Self-Recursive Learning & Daemon Isolation (`formal/proof_07_guardrails_learning.smt2`, 7 theorems)

Models `crates/cobordum-domain/src/guardrails.rs`, `learning.rs`, `eval.rs`, and `rbac.rs`:

| Theorem ID | Verified Invariant (`unsat`) |
|---|---|
| `7a_guardrail_block_dominance` | Any triggered `Block` rule forces aggregate `allowed = false` regardless of other guardrail actions. |
| `7a_guardrail_block_inductive_absorption` | `Block` sets `allowed = false` and no subsequent `GuardrailAction` can ever restore `allowed = true`. |
| `7b_learning_no_permission_weakening` | An accepted learning candidate never weakens permissions, re-enables disabled tools, or adds tools, writable stores, or MCP servers. |
| `7b_learning_multigen_transitivity` | Permission non-weakening is transitive across recursive learning generations. |
| `7c_eval_gate_no_regression` | The eval gate never promotes a candidate with a score regression or any contract violation. |
| `7d_learning_strict_termination` | Any valid `RecursiveLearningPolicy` strictly terminates with `generations_executed <= max_recursion_depth <= 5`. |
| `7e_daemon_principal_zero_org_auth` | `MachineDaemon` can never satisfy `OrgRead`, `OrgManage`, `OrgOwn`, `ProjectRead`, or `ProjectManage` even if org/project membership rows exist. |

#### Proof 8 — Multi-Agent Swarms, Inter-Agent Auth & Taint Non-Laundering (`formal/proof_08_swarm_multiagent.smt2`, 12 theorems)

Models `crates/cobordum-domain/src/swarm.rs`, `sandbox_contract.rs`, and `crates/cobordum-app/src/swarm_service.rs`:

| Theorem ID | Verified Invariant (`unsat`) |
|---|---|
| `8a_inter_agent_tenant_isolation` | Cross-org or cross-project inter-agent actions are always `Unauthorized` and denied for `List`, `Read`, `SendMessage`, and `Stop`. |
| `8b_stop_agent_ancestor_only` | `Stop` is never allowed for `SelfAgent`, `AuthorizedPeer`, or `Unauthorized` — only same-tenant `DirectChild` or `Descendant`. |
| `8c_no_message_to_archived_agent` | `SendMessage` is never authorized when `target_is_active` is `false`, regardless of relation. |
| `8d_spawn_quota_hard_bounds` | `check_spawn_quota` strictly enforces `MAX_SUBAGENT_DEPTH` (`8`), `MAX_SWARM_AGENTS` (`64`), `max_subagents`, and `max_instances`. |
| `8e_subagent_privilege_stripping_and_depth_cap` | `derive_subagent_config` strips privileged and depth-cap tools from both `definition.tools` and `effective_tools`, preserved across recompilation and `depth + 1`. |
| `8f_swarm_dag_strict_acyclicity` | Kahn topological rank postcondition `dep(u, v) => rank(v) < rank(u)` forbids self-loops, 2-cycles, 3-cycles, and 4-cycles. |
| `8g_cascade_archive_no_active_orphans` | Cascading archive of a target and all descendants leaves zero `Active` agents in the target's subtree. |
| `8h_swarm_axioms_nontrivial_reachability` | **Non-vacuity check**: concrete valid coordinator→child spawn, peer read/message, ancestor stop, and sub-cap config derivation are simultaneously permitted. |
| `8i_taint_monotonic_no_laundering` | `join_taint` is strictly monotonic and `Untrusted`-absorbing; no multi-hop spawn/message chain can downgrade `Untrusted` taint. |
| `8j_swarm_all_peers_strict_swarm_isolation` | An `all_peers = true` swarm agent never authorizes `List`, `Read`, `SendMessage`, or `Stop` on a same-project non-descendant outside `swarm_profiles`. |
| `8k_archived_irreversible_under_inflight_turn` | Once reloaded storage state is `StArchived`, no in-flight turn completion or tool attempt can resurrect `StActive` or permit `spawn_agent`. |
| `8l_sandbox_mode_upgrade_only` | Across CLI, manifest, and agent layers, any `SmDualSandbox` forces effective mode `SmDualSandbox` (never downgraded). |

#### Proof 9 — Open Factory Spec v0.2.0 Compiler & Runtime (`formal/proof_09_open_factory.smt2`, 12 theorems)

Models `crates/cobordum-domain/src/open_factory.rs` and `crates/cobordum-app/src/open_factory_service.rs`:

| Theorem ID | Verified Invariant (`unsat`) |
|---|---|
| `9a_single_effective_foreman_and_root_exclusivity` | Executable `foreman_and_root_valid` enforces a unique effective foreman, foreman-owned root blueprint scope, and zero foreman nesting. |
| `9b_blueprint_worker_containment_acyclic` | Kahn topological rank forbids 1-cycle, 2-cycle, 3-cycle, and 4-cycle worker containment across nested blueprint scopes. |
| `9c_blueprint_start_never_end_and_end_reachable` | Finite-hop `dist_to_end` enforces `start.to != end` and forbids edgeless or non-terminating scopes. |
| `9d_blueprint_bounded_transition_termination` | Blueprint stage transitions strictly respect default budget `32`, hard cap `128`, and reject zero budgets. |
| `9e_scorer_isolation_from_worker_defaults` | Scorer `model`, `runner`, `secrets`, and `mcpServers` never inherit from `workerDefaults` under tri-state overrides. |
| `9f_factory_hooks_non_removable_and_deny_dominance` | Symmetric worker + factory hook safety, capability failure, `onAsk: fail_run => !allowed`, and non-strict diagnostic semantics. |
| `9g_human_gate_pause_necessity` | `evaluate_gate_pause` satisfies all 3 exact branches (`Paused`, `Skipped`, `Satisfied`). |
| `9h_webhook_credential_header_and_secret_safety` | Webhook schema forbids all 14 credential headers and runtime auth fails closed on disabled, missing secret, invalid token, or invalid HMAC. |
| `9i_scorer_label_pass_fail_partition` | Valid scorer labels in `[0, 1]` enforce `passingScore > 0` and strictly partition passing vs failing verdicts. |
| `9j_benchmark_task_bijection_and_sha_pin` | `suite.tasks` and `tasks/<slug>.yaml` form a strict 1:1 bijection and shorthand/structured refs require 40-hex SHAs. |
| `9k_shared_component_no_privilege_escalation` | Shared settings forbid all 5 factory-identity fields; shared workers cannot escalate repos, drop factory hooks, or inherit Warp base hooks. |
| `9l_ofs_axioms_nontrivial_reachability` | **Non-vacuity check**: concrete valid Open Factory satisfies all shared validators (`9a`..`9k`) across all branches simultaneously. |

---

## 2. Fail-Closed CI/CD & Tamper-Evident Evidence Architecture

Every pull request, merge queue build, `main` push, and `v*` release tag passes through a fail-closed, SHA-256-fingerprinted evidence pipeline. Every workflow declares top-level `permissions: {}` (least privilege), pins every third-party GitHub Action to a 40-char commit SHA, pins container/service/Dockerfile images to `@sha256:` digests, sets `persist-credentials: false` on `actions/checkout`, and forbids `${{ ... }}` interpolation inside `run:` blocks (verified statically on every run by `scripts/ci/check_workflows.py`).

```mermaid
flowchart LR
    subgraph Verify["Reusable Core Verification (_reusable-verify.yml)"]
        SELF["evidence-selftest<br/>(test_*.py + check_workflows.py)"]
        RQ["rust-quality<br/>(fmt, clippy, purity,<br/>unsafe=forbid, tests)"]
        FP["formal-proofs<br/>(Z3 9 files, 67/67 unsat)"]
        IC["infra-contracts<br/>(K8s overlays, zero-Nginx,<br/>OpenAPI, examples)"]
        PG["postgres-integration<br/>(Postgres 17 E2E +<br/>audit-verify fail-closed)"]
        SEC["security<br/>(cargo-audit, cargo-deny,<br/>rsa absent, CycloneDX)"]
    end

    subgraph Build["Platform & Container Suites"]
        BIN["Multi-OS Binaries<br/>(PR: 3 OSes / CD: 7 targets +<br/>4 raw daemon installers)"]
        DOCK["Static Musl Distroless<br/>(PR: amd64 no-push /<br/>CD: native amd64 + arm64<br/>pre-push E2E + Trivy -> GHCR)"]
    end

    subgraph Gate["Tamper-Evident Evidence Gate"]
        AGG["collect_evidence.py<br/>-> evidence-manifest.json<br/>+ manifest_fingerprint_sha256"]
        VER["verify_evidence.py<br/>(fail-closed schema, SHA-256,<br/>git_sha, invariant checks)"]
        PUB["PR Sticky Comment /<br/>GitHub Release + SLSA<br/>Provenance & SBOM Attestations"]
    end

    Verify --> AGG
    Build --> AGG
    AGG --> VER
    VER --> PUB
```

### Workflow Breakdown

#### 1. Pull Requests & Merge Queue (`.github/workflows/ci.yml`)
- **`verify`** (calls `_reusable-verify.yml` with `artifact-prefix: pr-evidence`): runs `evidence-selftest`, `rust-quality`, `formal-proofs`, `infra-contracts`, `postgres-integration` (against digest-pinned `postgres:17-alpine`), and `security`.
- **`binary-smoke-pr`**: 3-OS native matrix (`x86_64-unknown-linux-gnu` on `ubuntu-24.04`, `aarch64-apple-darwin` on `macos-15`, `x86_64-pc-windows-msvc` on `windows-2025`), running `cargo clippy -D warnings`, `cargo test`, building `cobordum` + `cobordum-daemon`, and running `collect_binary_smoke.py`.
- **`docker-smoke-pr`**: builds `cobordum:pr-smoke` (`linux/amd64`, **`push: false`**), scans with Trivy (`vuln,secret`), and runs `collect_container_evidence.py` (distroless no-shell, non-root UID `65532`, Postgres 17 E2E, metrics port isolation `404` on `:8000`, fail-closed `audit-verify`, graceful `SIGTERM` exit `0`).
- **`CI Evidence Gate` (`ci-gate`)**: downloads all `pr-evidence-suite-*` JSONs, aggregates `evidence-manifest.json` (`--mode pr`) via `collect_evidence.py`, renders `SUMMARY.md`, uploads the 30-day bundle, and fails closed via `verify_evidence.py` + verifying every upstream job succeeded.
- **`pr-evidence-comment`**: same-repo PRs only (`head.repo.full_name == github.repository`); creates or updates a sticky PR comment anchored by `<!-- cobordum-ci-evidence -->`.

#### 2. Continuous Delivery & Releases (`.github/workflows/cd-release.yml`)
- **Triggers**: pushes to `main` (rolling pre-release tag **`edge`**, version `<cargo_ver>-edge.<short_sha>`) and semver tags **`vX.Y.Z[-prerelease]`** (immutable release; `preflight` fails closed if tag version does not match `Cargo.toml` `[workspace.package].version`).
- **`verify`**: runs the full `_reusable-verify.yml` suite (`cd-evidence`).
- **`binaries`** (calls `_reusable-build-binaries.yml`): builds, packages reproducible archives (`SOURCE_DATE_EPOCH`, PAX tar / deflated zip), and smoke-tests all **7 multi-OS targets**:
  - Linux glibc (built inside digest-pinned `rust:1.100.1-bookworm` for glibc `<= 2.36` floor): `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`.
  - Linux static musl (`-C target-feature=+crt-static -C link-arg=-Wl,-z,stack-size=2097152`): `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl` + raw daemon installers **`cobordum-daemon-linux-amd64`**, **`cobordum-daemon-linux-arm64`**.
  - macOS (`macos-15` with Rosetta 2 smoke-testing x86_64): `aarch64-apple-darwin` (deployment target `11.0`), `x86_64-apple-darwin` (`10.15`) + raw daemon installers **`cobordum-daemon-darwin-arm64`**, **`cobordum-daemon-darwin-amd64`**.
  - Windows (`windows-2025`): `x86_64-pc-windows-msvc` (`.zip`).
- **`docker`** (calls `_reusable-docker-publish.yml`):
  - **`build-and-test-arch`**: native builds on `ubuntu-24.04` (`linux/amd64`) and `ubuntu-24.04-arm` (`linux/arm64`) using `Dockerfile` (multi-stage static musl into digest-pinned `gcr.io/distroless/static-debian13:nonroot`, UID `65532`). Runs **pre-push Trivy + Postgres 17 E2E + PQC `audit-verify` gate BEFORE logging into GHCR**; only passing images are pushed by digest with BuildKit provenance (`mode=max`) and SBOM.
  - **`merge-index`**: merges verified amd64 + arm64 digests into a multi-arch OCI index (`:main`, `:edge`, `:sha-<short>` on `main`; `:vX.Y.Z`, `:X.Y`, `:X`, and `:latest` only on stable non-prerelease tags).
  - **`verify-and-sbom`**: isolated read-only job (`packages: read` only, zero OIDC tokens) running Trivy on the merged GHCR index, verifying multi-arch OCI manifest via `collect_container_evidence.py`, and generating an **SPDX JSON SBOM** (`container-spdx.json`) via Syft (`anchore/sbom-action`).
  - **`attest-container`**: dedicated job holding `id-token: write` + `attestations: write` solely for official GitHub actions (`actions/attest-build-provenance` + `actions/attest-sbom` pushed to GHCR).
- **`CD Fail-Closed Evidence Gate` (`cd-evidence-gate`)**: aggregates all suites + companion artifacts (`evidence.json`, `cobordum-cyclonedx.json`, `container-spdx.json`, `trivy-container.json`), uploads a 90-day evidence bundle, and runs `verify_evidence.py` across all 7 expected binary targets.
- **`publish-release`**: runs **only** if `cd-evidence-gate` succeeds (never `if: always()`). Invokes `package_release.py manifest` to assemble `release-manifest.json` + `SHA256SUMS.txt` (cross-checked against binary suite SHA-256 digests), cleans stale rolling `edge` assets on `main`, publishes the GitHub Release with `SUMMARY.md` as release body, and runs `actions/attest-build-provenance` over all archives, raw daemon binaries, `SHA256SUMS.txt`, `release-manifest.json`, and `evidence-manifest.json`.

#### 3. Scheduled Security Audit & Dependabot (`.github/workflows/security.yml` & `.github/dependabot.yml`)
- **`security.yml`** runs every Monday at `06:00 UTC` plus on `main` push, PRs, and manual dispatch:
  - `rust-supply-chain`: runs `collect_security.py` (`verify_rsa_uncompiled` proving `rsa` is absent from `cargo tree --locked --workspace --target all` and enforcing zero ignores in `.cargo/audit.toml` + strict unmaintained-only allowlist in `deny.toml`, `cargo audit --json`, `cargo deny`, and CycloneDX 1.5 SBOM generation from `Cargo.lock`).
  - `trivy-fs-and-config`: Trivy filesystem vulnerability/secret scan (`CRITICAL,HIGH`) and IaC misconfiguration scan over `Dockerfile`, `compose.yaml`, and `deploy/k8s/`.
  - `workflow-hygiene`: runs `scripts/ci/check_workflows.py` and Python unit self-tests (`test_evidence_tools.py`).
  - `security-gate`: fails if any security job does not report `success`.
- **`.github/dependabot.yml`**: weekly (Monday `06:00 UTC`) automated PRs for `cargo` (grouped minor/patch), `github-actions` (all grouped), and `docker`.

---

## 3. Evidence Harness (`scripts/ci/*`) & Local Execution

All scripts under `scripts/ci/` depend **solely on Python 3 stdlib** (zero `pip` dependencies):

| Script | Responsibility |
|---|---|
| `evidence_lib.py` | Shared schema `v1.0.0` envelope builder, SHA-256 hashing, secret redaction, canonical `compute_manifest_fingerprint`, and CycloneDX SBOM generator. |
| `collect_rust_quality.py` | Runs `rustfmt`, `clippy -D warnings`, `hexagonal_domain_purity` (verifying zero forbidden deps in `cobordum-domain`), `unsafe_code_forbid` across all 7 crates, and per-crate `cargo test`. |
| `collect_formal_proofs.py` | Executes `./formal/run_proofs.sh` and checks `formal/evidence.json` integrity (`>= 9` files including `proof_09_open_factory.smt2`, `>= 67` theorems, per-file sum equality, 100% `unsat`, valid SHA-256 digests). |
| `collect_infra_contracts.py` | Validates all 4 Kustomize overlays (`base`, `local-kind`, `production` dual-sandbox, `gateway-api`), zero Nginx coupling, hardened security contexts, metrics route isolation, OpenAPI duplicate/ref checks, and `cobordum validate --json` on all `examples/*.yaml` plus `examples/open-factory`. |
| `collect_postgres_integration.py` | Tests idempotent `cobordum migrate`, fail-closed `audit-verify` without key, live `:8000` API + `:9090` isolated metrics (`404` on `:8000/metrics`), `/readyz` PQC signer `Ed25519+ML-DSA-65`, and read-only `audit-verify --pqc-public-key-file`. |
| `collect_security.py` | Enforces `verify_rsa_uncompiled`, `.cargo/audit.toml` / `deny.toml` ignore allowlists, `cargo-audit`, `cargo-deny`, and CycloneDX SBOM output. |
| `collect_binary_smoke.py` | Verifies archive/binary SHA-256 digests, static ELF linking on musl targets, `--version`, offline manifest validation, and smoke tests. |
| `collect_container_evidence.py` | Validates OCI metadata, UID `65532` non-root, distroless no-shell, Trivy zero `CRITICAL`/`HIGH`/secrets, live Postgres 17 E2E, isolated metrics, fail-closed `audit-verify`, and graceful `SIGTERM` exit `0`. |
| `collect_evidence.py` | Aggregates all `suites/*.json` into `evidence-manifest.json` with `manifest_fingerprint_sha256`. |
| `verify_evidence.py` | Fail-closed verifier validating schema, `manifest_fingerprint_sha256`, every suite SHA-256 & `git_sha`, required suite sets by mode (`local`, `pr`, `main`, `release`), required check IDs, and domain-specific invariants. |
| `render_evidence_summary.py` | Renders human-readable Markdown `SUMMARY.md` for GitHub Job Summaries, PR comments, and Release notes. |
| `check_workflows.py` | Static linter enforcing 40-char action SHA pinning, `permissions: {}`, job-level reusable workflow permissions, `persist-credentials: false`, zero `${{ }}` in `run:`, and `@sha256:` image digests in workflows and `Dockerfile`. |
| `package_release.py` | Builds reproducible `.tar.gz`/`.zip` archives, raw daemon installer binaries, `SHA256SUMS.txt`, and `release-manifest.json` cross-checked against binary smoke evidence. |
| `test_evidence_tools.py` | Self-test unit suite verifying that tampering with any digest, theorem count, Trivy count, workflow pin, or manifest fingerprint is rejected fail-closed. |
| `run_local_evidence.sh` | Runs the local evidence workflow end-to-end and outputs `target/evidence/evidence-manifest.json` + `SUMMARY.md`. |

### Running Locally

```sh
make evidence-test   # Run Python stdlib unit self-tests (scripts/ci/test_evidence_tools.py)
make evidence        # Run self-tests + local fail-closed evidence bundle -> target/evidence/
make verify          # Fast local gate: fmt, clippy, tests, 67 Z3 proofs, K8s overlays
```
