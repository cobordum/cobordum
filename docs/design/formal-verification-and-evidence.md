# Formal Verification & Fail-Closed CI/CD Evidence

The core suite runs 67 Z3 queries across nine SMT-LIB2 files. Additional [review models](../../review/formal) cover claims, transactions, admission, scheduling and recovery. The [runner](../../review/verify.py) checks for reachable premises and compares selected functions with the compiled Rust implementation.

The [evidence harness](../../scripts/ci) uses the Python standard library to collect and verify code quality, formal checks, infrastructure, PostgreSQL, binary and release results. The separate [HTTP replay](../../review/http_contracts.py) needs [additional Python packages](../../review/requirements.txt).

- [Documentation Index](../README.md) · [Project Overview](../../README.md)
- [Getting Started](../getting-started.md) · [Multiple Installations, Tenants & Machines](../multi-installation.md) · [Building Software Factories](../software-factories.md)
- [System Architecture](./architecture.md) · [Security & Dual-Sandbox Design](./security-and-dual-sandbox.md)

---

## 1. Z3 Formal Verification Suite (9 Files, 67 Theorems)

Each query under `formal/` asks Z3 whether a counterexample exists. An **`unsat`** answer rules out counterexamples within the model and its assumptions. The reachability checks `8h` and `9l` also exercise specific admitted configurations.

`make review` runs this suite and [the review runner](../../review/verify.py). The runner pins the expected answers for [additional models](../../review/formal) and checks that every negative query there, plus 62 of the original theorems, is satisfiable immediately before its final assertion. The five audit-chain queries use quantified axioms over infinite sorts and are excluded from this prefix check. A satisfiable prefix can still leave an individual branch unreachable. The runner also compares selected functions with [compiled Rust observations](../../crates/cobordum-domain/examples/proof_cases.rs). Agreement holds on those inputs. The SQL, asynchronous workers and external services need separate integration tests.

The JSON form, `python3 review/verify.py --json`, reports each review model’s SHA-256 digest, expected SAT witnesses, UNSAT results and SAT prefix checks. It also reports the core premise count and row count for every compiled comparison group. The [evidence checker](../../scripts/ci/review_evidence.py) compares `metrics.review` in `suites/formal-proofs.json` with the checkout’s model files, `review/expected.json` and comparison inventory. Use the same sources when replaying a bundle offline. Check IDs must be unique within a suite. Repeated JSON fields and unsuccessful proof commands invalidate a pass.

### Checking the runtime contracts

CI and release builds use Z3 5.5.0 from the [pinned solver wheels](../../review/z3-requirements.txt). Ubuntu 24.04's Z3 4.8.12 timed out on the unbounded string query for scoped gate names. To reproduce the pipeline on Linux or macOS with a supported wheel, run the following from the repository root.

```sh
python3 -m venv target/proof-env
target/proof-env/bin/python -m pip install --only-binary=:all: --require-hashes -r review/z3-requirements.txt
Z3_BIN="$PWD/target/proof-env/bin/z3" make review
```

Run `make review` for the core proofs, review models and compiled comparisons. For a live HTTP replay with scripted loopback services, run these commands from the repository root in an activated Python 3.10+ virtual environment.

```sh
python3 -m pip install -r review/requirements.txt
make api-contracts
```

The replay uses a temporary SQLite installation. The PostgreSQL CI job repeats it against a fresh database. To reproduce that step with the default Cargo target directory, set `COBORDUM_TEST_POSTGRES_URL` to a new disposable PostgreSQL database and run `python3 review/http_contracts.py --postgres`. Run `make postgres-test` for independent connection pools and processes on a disposable database. Do not use a deployed installation for these tests. The runner requires a successful Cargo exit and each expected test name exactly once. An empty filter result fails.

### Execution & Integrity Harness (`./formal/run_proofs.sh` & `formal/evidence.json`)

Running `./formal/run_proofs.sh` (or `make proofs`) executes Z3 against all 9 proof files and emits `formal/evidence.json` (`schema_version: "1.0.0"`):
- Computes the exact SHA-256 digest of each `.smt2` source file.
- Requires one unique theorem ID per query. The collector checks IDs and descriptions in source order, all results `unsat`, clean solver exits and no unexpected output.
- Set `COBORDUM_PROOF_OUTPUT` to place the report outside the source tree. The collector's `--use-existing` option only checks an existing report. A complete CI bundle requires fresh solver and Rust comparisons.

### Complete Breakdown of All 9 Proof Files & 67 Theorems

#### Proof 1 — Agent Execution State Machine (`formal/proof_01_state_machine.smt2`, 8 theorems)

The [execution probe](../../crates/cobordum-domain/examples/proof_cases/execution.rs) compares every field of `SelectionResult` on 8,408 validated inputs and checks all 36 pairs of `ToolCallState` values. [The domain selector](../../crates/cobordum-domain/src/execution.rs) prioritizes Initial, Retry, Semantic, Config, Tools, OutputLimit and Checkpoint after batch and steering decisions. A future deadline retains priority over queued input. The head updates are a specification with fresh event numbers. The live worker has its own queue, lease and interaction paths.

| Theorem ID | Verified Invariant (`unsat`) |
|---|---|
| `1a_determinism` | Equal views and clocks cannot choose distinct tasks or results. |
| `1a_totality` | The ordered selector always returns a witness for the minimum eligible rank. |
| `1b_mutual_exclusion_base` | Initial sequence numbers fit in range and the batch and output-limit pointers are empty. |
| `1b_mutual_exclusion_inductive` | Every modeled head update preserves exclusion of simultaneous batch and output-limit pointers. |
| `1c_priority_dominance` | A live incomplete batch on an active agent runs or waits ahead of steering, model and queue. |
| `1d_crash_recovery_non_reexecution` | A committed interruption completes a running call. No completed call admits another state transition. |
| `1e_stop_sequence_monotonic` | Head updates preserve sequence bounds and never decrease `stop_sequence`. |
| `1e_canceled_batch_never_reselected` | Cancellation establishes a cutoff preserved by arbitrary later updates. Both tool dispatch and continuation exclude that batch. |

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

The policy model holds the tool ID and effective policy fixed while answers can arrive on different steps. The [compiled checks](../../crates/cobordum-domain/examples/proof_cases/governance.rs) compare normalized forms and approval decisions from [interaction.rs](../../crates/cobordum-domain/src/interaction.rs). The main probe checks both callers against `ToolPermission::evaluate_transition`. Layer composition is a specification. The application separately checks live configuration, guardrails and storage claims.

| Theorem ID | Verified Invariant (`unsat`) |
|---|---|
| `4a_deny_dominance_direct` | An `AlwaysDeny` tool can never reach `Ready` or `Running` regardless of caller or human approval. |
| `4a_deny_dominance_lattice` | Any `AlwaysDeny` layer in org/project/tool policy composition blocks `Ready` and `Running`. |
| `4b_ask_necessity` | An `AlwaysAsk` tool can reach `Ready` or `Running` only after a matching, normalized Allow. A concrete approval after waiting succeeds. |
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

The [planner](../../crates/cobordum-domain/src/compaction.rs) filters safe event boundaries and keeps the first prefix closest to the requested token target. The proof follows an arbitrary supplied interval through each scan step, allowing every other interval to block the same cut. A caller that omits an interval cannot rely on its protection. The [compiled probe](../../crates/cobordum-domain/examples/proof_cases/compaction.rs) checks the boundary validator and three-event scans with overlapping, nested and open intervals, ties and integer limits.

| Theorem ID | Verified Invariant (`unsat`) |
|---|---|
| `6a_cumulative_continuity` | Every valid compaction plan satisfies `start == prior_summarized_through + 1`. |
| `6a_consecutive_no_gap_no_overlap` | Consecutive compaction plans have zero gap, zero overlap, and strictly advance. |
| `6b_verbatim_opening_protection` | When `opening_requires_verbatim = true`, `end < opening_seq` always holds. |
| `6c_atomic_group_single` | Neither the prior cut nor the end of the new window splits a supplied atomic group. |
| `6c_atomic_groups_universal_disjoint` | Every scan step preserves all groups and keeps the first nearest safe prefix. The historical ID remains, and the proof now allows overlap. |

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

The [compiled checks](../../crates/cobordum-domain/examples/proof_cases/governance.rs) compare the decision table for peer access and lineage with [swarm.rs](../../crates/cobordum-domain/src/swarm.rs). They exercise all 512 dependency graphs and all 64 parent maps on three named agents. The general proofs assume a valid topological order for accepted graphs and complete traversal for cascading archive.

The [workflow model](../../review/formal/workflows.smt2) also checks how child pauses and failures affect the swarm outcome. Its [Rust comparisons](../../crates/cobordum-domain/examples/proof_cases/workflows.rs) cover all 56 participant states and all nine pairs of outcomes. The remaining queries model admission limits, denied tool calls, turn settlement and learning publication. They assume serialized admission and atomic writes. The [storage tests](../../crates/cobordum-adapters/tests/storage_transactions.rs) exercise those assumptions across independent connection pools.

| Theorem ID | Verified Invariant (`unsat`) |
|---|---|
| `8a_inter_agent_tenant_isolation` | Cross-org or cross-project inter-agent actions are always `Unauthorized` and denied for `List`, `Read`, `SendMessage`, and `Stop`. |
| `8b_stop_agent_ancestor_only` | `Stop` is never allowed for `SelfAgent`, `AuthorizedPeer`, or `Unauthorized` — only same-tenant `DirectChild` or `Descendant`. |
| `8c_no_message_to_archived_agent` | `SendMessage` is never authorized when `target_is_active` is `false`, regardless of relation. |
| `8d_spawn_quota_hard_bounds` | `check_spawn_quota` strictly enforces `MAX_SUBAGENT_DEPTH` (`8`), `MAX_SWARM_AGENTS` (`64`), `max_subagents`, and `max_instances`. |
| `8e_subagent_privilege_stripping_and_depth_cap` | `derive_subagent_config` strips privileged and depth-cap tools from both `definition.tools` and `effective_tools`, preserved across recompilation and `depth + 1`. |
| `8f_swarm_dag_strict_acyclicity` | Under `dep(u, v) => rank(v) < rank(u)`, induction over nonempty paths excludes cycles of any finite length. |
| `8g_cascade_archive_no_active_orphans` | Cascading archive of a target and all descendants leaves zero `Active` agents in the target's subtree. |
| `8h_swarm_axioms_nontrivial_reachability` | **Non-vacuity check**: concrete valid coordinator→child spawn, peer read/message, ancestor stop, and sub-cap config derivation are simultaneously permitted. |
| `8i_taint_monotonic_no_laundering` | `join_taint` is monotone and idempotent. A chain of joins cannot downgrade `Untrusted` taint. |
| `8j_swarm_all_peers_strict_swarm_isolation` | An `all_peers = true` swarm agent never authorizes `List`, `Read`, `SendMessage`, or `Stop` on a same-project non-descendant outside `swarm_profiles`. |
| `8k_archived_irreversible_under_inflight_turn` | Once reloaded storage state is `StArchived`, no in-flight turn completion or tool attempt can resurrect `StActive` or permit `spawn_agent`. |
| `8l_sandbox_mode_upgrade_only` | Across CLI, manifest, and agent layers, any `SmDualSandbox` forces effective mode `SmDualSandbox` (never downgraded). |

#### Proof 9 — Open Factory Spec v0.2.0 Compiler & Runtime (`formal/proof_09_open_factory.smt2`, 12 theorems)

Models `crates/cobordum-domain/src/open_factory.rs` and `crates/cobordum-app/src/open_factory_service.rs`:

| Theorem ID | Verified Invariant (`unsat`) |
|---|---|
| `9a_single_effective_foreman_and_root_exclusivity` | Executable `foreman_and_root_valid` enforces a unique effective foreman, foreman-owned root blueprint scope, and zero foreman nesting. |
| `9b_blueprint_worker_containment_acyclic` | Kahn topological rank forbids 1-cycle, 2-cycle, 3-cycle, and 4-cycle worker containment across nested blueprint scopes. |
| `9c_blueprint_start_never_end_and_end_reachable` | The start has a nonempty route to the end. Strictly descending witness ranks exclude disconnected cycles from reachability. Execution can still take a loop until the transition budget runs out. |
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
- **`binary-smoke-pr`**: 3-OS native matrix (`x86_64-unknown-linux-gnu` on `ubuntu-24.04`, `x86_64-apple-darwin` on `macos-15-intel`, `x86_64-pc-windows-msvc` on `windows-2025`), running `cargo clippy -D warnings`, `cargo test`, building `cobordum` + `cobordum-daemon`, and running `collect_binary_smoke.py`. The macOS job also cross-compiles both binaries for `aarch64-apple-darwin` and checks them with `--not-run`, as the release workflow does.
- **`docker-smoke-pr`**: builds `cobordum:pr-smoke` (`linux/amd64`, **`push: false`**), scans with Trivy (`vuln,secret`), and runs `collect_container_evidence.py` (distroless no-shell, non-root UID `65532`, Postgres 17 E2E, metrics port isolation `404` on `:8000`, fail-closed `audit-verify`, graceful `SIGTERM` exit `0`).
- **`CI Evidence Gate` (`ci-gate`)**: downloads all `pr-evidence-suite-*` JSONs, aggregates `evidence-manifest.json` (`--mode pr`) via `collect_evidence.py`, renders `SUMMARY.md`, uploads the 30-day bundle, and fails closed via `verify_evidence.py` + verifying every upstream job succeeded.
- **`pr-evidence-comment`**: same-repo PRs only (`head.repo.full_name == github.repository`); creates or updates a sticky PR comment anchored by `<!-- cobordum-ci-evidence -->`.

The optional `.github/workflows/e2e.yml` runs the [end-to-end suite](../../e2e/README.md) against Rauthy, OpenObserve, Forgejo and a Docker Engine, first on Docker Compose and then with the shipped manifests on kind. It is slow, so it runs only when started by hand or when a pull request has the `e2e` label. The CI gate does not depend on it.

#### 2. Continuous Delivery & Releases (`.github/workflows/cd-release.yml`)
- **Triggers**: pushes to `main` (rolling pre-release tag **`edge`**, version `<cargo_ver>-edge.<short_sha>`) and semver tags **`vX.Y.Z[-prerelease]`** (immutable release; `preflight` fails closed if tag version does not match `Cargo.toml` `[workspace.package].version`).
- **`verify`**: runs the full `_reusable-verify.yml` suite (`cd-evidence`).
- **`binaries`** (calls `_reusable-build-binaries.yml`): builds, packages reproducible archives (`SOURCE_DATE_EPOCH`, PAX tar / deflated zip), and checks all **7 multi-OS targets**. All but `aarch64-apple-darwin` are run in a smoke test:
  - Linux glibc (built inside digest-pinned `rust:1.100.1-bookworm` for glibc `<= 2.36` floor): `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`.
  - Linux static musl (`-C target-feature=+crt-static -C link-arg=-Wl,-z,stack-size=2097152`): `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl` + raw daemon installers **`cobordum-daemon-linux-amd64`**, **`cobordum-daemon-linux-arm64`**.
  - macOS (`macos-15-intel`, because arm64 macOS runners can be unavailable): `x86_64-apple-darwin` (deployment target `10.15`) and `aarch64-apple-darwin` (`11.0`) + raw daemon installers **`cobordum-daemon-darwin-arm64`**, **`cobordum-daemon-darwin-amd64`**.
    An Intel Mac cannot run arm64 programs, so no release run executes the `aarch64-apple-darwin` binaries. Their evidence has `executed: false`. The gate accepts that for this target only, and requires a passing `macos_arm64_static` check: arm64 executable, macOS 11.0 as the oldest version, system libraries only and a valid code signature.
  - Windows (`windows-2025`): `x86_64-pc-windows-msvc` (`.zip`).
- **`docker`** (calls `_reusable-docker-publish.yml`):
  - **`build-and-test-arch`**: native builds on `ubuntu-24.04` (`linux/amd64`) and `ubuntu-24.04-arm` (`linux/arm64`) using `Dockerfile` (multi-stage static musl into digest-pinned `gcr.io/distroless/static-debian13:nonroot`, UID `65532`). Runs Trivy, Postgres 17 E2E and PQC `audit-verify` on a locally loaded image before logging into GHCR. A second build publishes by digest with BuildKit provenance (`mode=max`) and SBOM. The job pulls the published platform manifest by digest and compares its Docker configuration, platform and ordered uncompressed layers with the tested image before handing the index to the merge job.
  - **`merge-index`**: merges the published amd64 and arm64 digests into a multi-arch OCI index under a `:candidate-<run_id>-<attempt>` tag. Later jobs use its digest. The job also computes the planned release tags (`:main`, `:edge`, `:sha-<short>` on `main`; `:vX.Y.Z`, `:X.Y`, `:X`, and `:latest` only on stable non-prerelease tags), which `publish-tags` applies. Candidate tags stay in GHCR because deleting them needs a separate permission.
  - **`verify-and-sbom`**: isolated read-only job (`packages: read` only, zero OIDC tokens) running Trivy on the merged GHCR index, verifying multi-arch OCI manifest via `collect_container_evidence.py`, and generating one **SPDX JSON SBOM** per platform (`container-spdx-amd64.json`, `container-spdx-arm64.json`) via Syft (`anchore/sbom-action`). A Syft scan describes one platform, so each scan names the platform manifest by digest. The collector rejects a document whose subject is the index or another platform's manifest.
  - **`attest-container`**: dedicated job holding `id-token: write` + `attestations: write` solely for official GitHub actions (`actions/attest-build-provenance` + `actions/attest-sbom` pushed to GHCR). Provenance names the merged index. Each platform manifest has its own SBOM attestation. The release manifest records the file, checksum and subject of each SBOM under `container.spdx`. The offline verifier checks that both native runtime receipts match the merged repository and platform digests.
- **`CD Fail-Closed Evidence Gate` (`cd-evidence-gate`)**: aggregates all suites + companion artifacts (`evidence.json`, `cobordum-cyclonedx.json`, `container-spdx-amd64.json`, `container-spdx-arm64.json`, `trivy-container.json`), uploads a 90-day evidence bundle, and runs `verify_evidence.py` across all 7 expected binary targets.
- **`publish-tags`**: runs **only** if `cd-evidence-gate` succeeds. `promote_tags.py` reads the verified container evidence, points each release tag at that digest and checks what each tag resolves to. After a failed gate only the candidate tag exists. A promotion that fails partway can leave some tags moved, but only to the verified digest, and the job can be run again.
- **`publish-release`**: runs **only** if `cd-evidence-gate` and `publish-tags` succeed (never `if: always()`). Invokes `package_release.py manifest` to assemble `release-manifest.json` + `SHA256SUMS.txt` (cross-checked against binary suite SHA-256 digests), cleans stale rolling `edge` assets on `main`, publishes the GitHub Release with `SUMMARY.md` as release body, and runs `actions/attest-build-provenance` over all archives, raw daemon binaries, `SHA256SUMS.txt`, `release-manifest.json`, and `evidence-manifest.json`.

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
| `collect_formal_proofs.py` | Verifies the 67 Z3 checks and proof digests, then runs `review/verify.py` for model controls, expected witnesses and comparisons with compiled Rust. |
| `collect_infra_contracts.py` | Validates all 4 Kustomize overlays (`base`, `local-kind`, `production` dual-sandbox, `gateway-api`), zero Nginx coupling, hardened security contexts, metrics route isolation, OpenAPI duplicate/ref checks, and `cobordum validate --json` on all `examples/*.yaml` plus `examples/open-factory`. |
| `collect_postgres_integration.py` | Tests idempotent `cobordum migrate`, fail-closed `audit-verify` without key, live `:8000` API + `:9090` isolated metrics (`404` on `:8000/metrics`), `/readyz` PQC signer `Ed25519+ML-DSA-65`, and read-only `audit-verify --pqc-public-key-file`. |
| `collect_security.py` | Enforces `verify_rsa_uncompiled`, `.cargo/audit.toml` / `deny.toml` ignore allowlists, `cargo-audit`, `cargo-deny`, and CycloneDX SBOM output. |
| `collect_binary_smoke.py` | Checks archive and binary digests, musl static linking, versions and manifests. Linux and macOS also run the served installer with local files and `--no-start`, including a bad-checksum case. With `--not-run`, allowed only for `aarch64-apple-darwin`, it checks the Mach-O headers and the code signature instead. |
| `postgres_pools.py` | Runs the PostgreSQL transaction tests against the explicit test database. The collector records each passing name and the Cargo exit code under `metrics.pool_tests` when invoked with `--with-pool-tests`. |
| `collect_container_evidence.py` | Validates OCI metadata, UID `65532` non-root, distroless no-shell, Trivy zero `CRITICAL`/`HIGH`/secrets, live Postgres 17 E2E, isolated metrics, fail-closed `audit-verify`, and graceful `SIGTERM` exit `0`. |
| `collect_evidence.py` | Aggregates suite JSON files and applies the same bundle checks as the verifier before reporting a pass. Suites must agree on commit, ref and workflow run. |
| `verify_evidence.py` | Fail-closed verifier validating schema, `manifest_fingerprint_sha256`, every suite SHA-256 & `git_sha`, required suite sets by mode (`local`, `pr`, `main`, `release`), required check IDs, and domain-specific invariants. |
| `render_evidence_summary.py` | Renders human-readable Markdown `SUMMARY.md` for GitHub Job Summaries, PR comments, and Release notes. |
| `check_workflows.py` | Static linter enforcing 40-char action SHA pinning, `permissions: {}`, job-level reusable workflow permissions, `persist-credentials: false`, zero `${{ }}` in `run:`, `@sha256:` image digests in workflows and `Dockerfile`, and release tags that move only after `cd-evidence-gate`. |
| `promote_tags.py` | Applies the release tags to the container digest recorded in the verified evidence and fails unless every tag resolves to it. |
| `package_release.py` | Checks the target inventory, archives, raw daemon installers and their `.sha256` files. Release assembly compares both binary digests and sizes with smoke evidence and includes the checksum files in `SHA256SUMS.txt`. |
| `test_evidence_tools.py` | Self-test unit suite verifying that tampering with any digest, theorem count, Trivy count, workflow pin, or manifest fingerprint is rejected fail-closed. |
| `run_local_evidence.sh` | Runs the local evidence workflow end-to-end and outputs `target/evidence/evidence-manifest.json` + `SUMMARY.md`. |

### Running Locally

```sh
make evidence-test   # Run Python stdlib unit self-tests (scripts/ci/test_evidence_tools.py)
make evidence        # Run self-tests + local fail-closed evidence bundle -> target/evidence/
make verify          # fmt, clippy, tests, Z3 and Rust comparisons, overlays and evidence self-tests
```

Set `CARGO_TARGET_DIR` to keep the build and its evidence in a separate directory. A successful run publishes `evidence/SUMMARY.md` and `evidence/evidence-manifest.json` under that directory. Earlier bundles move to `evidence.previous.*/evidence`. Failed runs retain their diagnostics in `evidence.run.*` and leave the previous bundle in place. The POSIX installer smoke test uses `curl` with local file URLs.

Local evidence distinguishes the base commit from the checkout observed during the run. The manifest includes `local_checkout` in its fingerprint. A modified checkout may include uncommitted modules. A clean label records checks at the start and end and does not freeze files during testing.

The local harness clears deployment settings from its environment. To include PostgreSQL, set `COBORDUM_EVIDENCE_POSTGRES_URL` to an **isolated disposable database** before running `make evidence`. The collector migrates that database twice and runs the independent pool tests. CI uses its own ephemeral PostgreSQL service. The PR, main and release gates require the `postgres_pool_tests` check and its named results. A standalone local invocation of the collector without `--with-pool-tests` can still produce smoke-only evidence.
