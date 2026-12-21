# Open Factory Spec (OFS v0.2.0)

> [Documentation Index](./README.md) · [Getting Started](./getting-started.md) · [Building Software Factories](./software-factories.md) · [CLI & API Reference](./cli-and-api-reference.md) · [Formal Verification & CI/CD Evidence](./design/formal-verification-and-evidence.md)

Cobordum natively validates and executes factories authored in the **[Open Factory Spec (OFS v0.2.0)](https://github.com/warpdotdev/open-factory-spec)** — a portable directory-based specification for AI software factories covering blueprints, workers, stages, skills, runners, hooks, webhooks, automations, LLM-as-a-judge scorers, comparative benchmarks, and shared component imports.

Cobordum maps every OFS v0.2.0 construct onto its own formally verified runtime (Hexagonal Architecture, Dual-Sandbox isolation, monotonic taint propagation, fail-closed hook/webhook enforcement, and SHA3-256 + `Ed25519+ML-DSA-65` audit ledger), backed by **12 dedicated Z3 SMT-LIB2 proofs** (`formal/proof_09_open_factory.smt2`).

---

## Quickstart with the Reference Factory

Cobordum ships a complete reference OFS v0.2.0 factory in [`examples/open-factory/`](../examples/open-factory/) alongside a shared component package in [`examples/open-factory-shared/`](../examples/open-factory-shared/):

```sh
# 1. Validate offline (also auto-detected by `cobordum validate examples/open-factory`)
cobordum factory validate examples/open-factory --json

# 2. Validate with an external shared component source (@shared/...)
cobordum factory validate examples/open-factory \
  --import shared=examples/open-factory-shared \
  --json

# 3. Run the blueprint against local Ollama (pauses at the `spec` human gate first)
cobordum factory run examples/open-factory \
  -m "Add a GET /healthz readiness endpoint with a unit test." \
  --ephemeral --json

# 4. Run end-to-end with the human gate approved and LLM-as-a-judge scorers enabled
cobordum factory run examples/open-factory \
  -m "Add a GET /healthz readiness endpoint with a unit test." \
  --gate-answer "spec:plan_approval=approved" \
  --run-scorers \
  --ephemeral --json

# 5. Run the comparative benchmark suite across all configured variants
cobordum factory benchmark examples/open-factory \
  --suite core-delivery \
  --ephemeral --json

# 6. Trigger an event-driven automation with an HMAC-SHA256 webhook signature
cobordum factory trigger examples/open-factory \
  --provider github \
  --event pull_request_opened \
  --payload '{"repository":{"full_name":"cobordum/cobordum"},"action":"opened"}' \
  --webhook github-pr \
  --webhook-secret-env GITHUB_PR_WEBHOOK_SECRET \
  --signature "sha256=<hex-hmac>" \
  --ephemeral --json
```

> **Cloud providers:** By default, local CLI execution targets `OLLAMA_BASE_URL` (or `http://127.0.0.1:11434`). Pass `--provider-url`, `--api-format` (`ollama-native`, `openai-chat-completions`, `openai-responses`, `anthropic-messages`), and `--api-key-env` to run against OpenAI, Anthropic, or any compatible endpoint. Add `--url`, `--token`, `--org`, and `--project` to execute against a remote Cobordum server.

---

## OFS v0.2.0 Directory Layout

An Open Factory is a directory rooted at `factory.yaml` (`schemaVersion: "0.2.0"`):

```text
examples/open-factory/
├── factory.yaml                              # Manifest, workerDefaults, scorerDefaults, blueprint, hooks, imports
├── stages/
│   ├── triage.md                             # Stage prompt + optional frontmatter (worker, params, gates)
│   ├── spec.md
│   ├── implement.md
│   ├── review.md
│   └── verify.md
├── workers/
│   ├── foreman/worker.md                     # Unique root foreman (owns top-level blueprint scope)
│   ├── implementer/
│   │   ├── worker.md                         # Worker config, model, skills, hooks, spawnableBy
│   │   └── skills/rust-tdd/SKILL.md          # Worker-scoped skill
│   └── reviewer/worker.md
├── skills/repo-conventions/SKILL.md          # Factory-scoped skill
├── runners/linux-ci.yaml                     # Execution runner profile
├── hooks/factory-policy/hooks.json           # Factory-level hooks (non-removable, always appended after worker hooks)
├── webhooks/github-pr.yaml                   # Inbound webhook schema & signature/token auth
├── automations/
│   ├── pr-review/automation.md               # Event-triggered automation
│   └── nightly-audit/automation.md           # Cron-scheduled automation
├── scorers/
│   ├── spec-quality/scorer.md                # LLM-as-a-judge scorer (inherits ONLY from scorerDefaults)
│   └── task-delivery/scorer.md
└── benchmarks/
    └── core-delivery/
        ├── suite.yaml                        # Comparative benchmark variants & scorers
        └── tasks/add-health-check.yaml       # Pinned 40-hex SHA benchmark task
```

Shared component packages (such as [`examples/open-factory-shared/`](../examples/open-factory-shared/)) declare `warp-factory-component-exports.yaml` and export reusable `workers`, `skills`, `runners`, `hooks`, `settings`, `routers`, `blueprints`, and `bundles` referenced as `@<alias>/<name>`.

---

## Key Semantics & Safety Guarantees

Cobordum enforces the full OFS v0.2.0 specification plus strict production security invariants:

| Area | Behavior in Cobordum |
|---|---|
| **Schema & YAML Hardening** | Validates `schemaVersion: "0.2.0"`, rejects duplicate YAML mapping keys, preserves declared gate order (`OrderedYaml`), rejects invalid `x-*` extensions on strict objects (`promptParam`, `blueprintImportGateOverrides`), and enforces YAML node/depth budgets (`50,000` nodes, depth `64`) and filesystem bundle caps (`2,048` files, `16 MiB`, zero symlinks, TOCTOU `(dev, ino)` verification). |
| **Blueprint Execution** | Enforces unique root `foreman`, acyclic nested worker containment (Kahn topological sort), `start.to != end`, finite reachability to `end` in every scope, and bounded transition budgets (default `32`, hard cap `128`). Stages owned by the enclosing scope worker execute **inline** in the same agent; stages owned by another worker launch a **child run** (`parent_agent_id`) with upgrade-only `SandboxIsolationMode`. |
| **Human Gates** | Declared gates execute in exact YAML order. Unanswered gates pause the run by creating a Cobordum `AgentInteraction` (`status: paused_on_gate`), returning the interaction ID and pending gate metadata; supplying `--gate-answer` (or `gate_answers` over HTTP) resumes through satisfied gates. |
| **Inheritance & Isolation** | `model`, `runner`, `networkPolicy`, and `harness.type` `null` inherit; `harness.reasoningLevel` and `harness.auth` `null` clear; `secrets`, `mcpServers`, and `hooks` replace (empty `[]`/`{}` clears); automation `requiredRepos` is additive. **Scorers inherit strictly from `scorerDefaults` and never from `workerDefaults`.** |
| **Hooks & Non-Removability** | Factory-level `hooks` always append after worker hooks and cannot be dropped by workers or shared components. Deny rules dominate allow rules; `onAsk: deny` skips the blocked worker (`execution_mode: "hook_denied"`, `0` tokens) and continues; `onAsk: fail_run`, hard denials, and strict hook load/exec errors fail the run closed. |
| **Webhooks & External Taint** | Schema validation rejects all 14 credential-bearing headers (`Authorization`, `Cookie`, `X-Api-Key`, etc.). Runtime HMAC verification binds the exact `raw_body` bytes to `payload` using SHA-256 constant-time comparison and strict signature scheme allowlisting; external webhook triggers elevate agent taint to `Untrusted`. |
| **Scorers & Benchmarks** | LLM-as-a-judge scorers evaluate outputs using their own resolved model (`scorerDefaults` / `scorer.md`) and partition `pass`/`fail` strictly around `passingScore`. Benchmarks enforce a 1:1 bijection between `suite.tasks` and `tasks/<slug>.yaml` plus pinned 40-hex commit SHAs. |

---

## CLI & HTTP API Reference

### CLI (`cobordum factory ...`)

| Command | Purpose |
|---|---|
| `cobordum validate <DIR\|factory.yaml> [--kind auto\|factory] [--json]` | Auto-detects `factory.yaml` and validates an OFS v0.2.0 directory offline. |
| `cobordum factory validate <DIR> [--import <ALIAS>=<DIR>]... [--json]` | Validates and compiles an OFS v0.2.0 directory and optional shared component imports. |
| `cobordum factory run <DIR> [-m <MSG>] [--stage <NAME>] [--automation <NAME>] [--worker <NAME>] [--gate-answer <STAGE:GATE=VAL>]... [--run-scorers] [--max-transitions <N>] [--import <ALIAS>=<DIR>]... [--provider-url <URL>] [--api-format <FMT>] [--api-key-env <VAR>] [--allow-local-exec] [--ephemeral] [--json] [REMOTE FLAGS]` | Runs a factory blueprint, specific stage (including disconnected stages), automation, or direct worker locally or against a remote Cobordum server. |
| `cobordum factory benchmark <DIR> --suite <SLUG> [--import <ALIAS>=<DIR>]... [--provider-url <URL>] [--api-format <FMT>] [--api-key-env <VAR>] [--allow-local-exec] [--ephemeral] [--json] [REMOTE FLAGS]` | Executes all variants and tasks of a benchmark suite and scores each run. |
| `cobordum factory trigger <DIR> --provider <PROV> --event <EVT> [--payload <JSON>] [--webhook <NAME>] [--signature <SIG>] [--auth-token <TOK>] [--webhook-secret-env <VAR>] [--import <ALIAS>=<DIR>]... [--provider-url <URL>] [--api-format <FMT>] [--api-key-env <VAR>] [--allow-local-exec] [--ephemeral] [--json] [REMOTE FLAGS]` | Authenticates an inbound event/webhook and dispatches all matching automations. |

### HTTP API (`/api/v1/orgs/{orgID}/projects/{projectID}/open-factory/*`)

All 4 endpoints enforce project RBAC before lookup (anti-oracle), accept an in-memory `OpenFactoryBundle` JSON payload (zero host filesystem access on the server), and return structured execution/validation JSON:

| Endpoint | Required Action | Request Body Fields |
|---|---|---|
| `POST .../open-factory/validate` | `ProjectRead` | `{ "bundle": OpenFactoryBundle }` |
| `POST .../open-factory/run` | `ProjectManage` | `{ "bundle", "message"?, "stage"?, "automation"?, "worker"?, "gate_answers"?, "run_scorers"?, "max_transitions"?, "provider_config"?, "sandbox_mode"?, "hook_context_commands"? }` |
| `POST .../open-factory/benchmark` | `ProjectManage` | `{ "bundle", "suite", "provider_config"?, "sandbox_mode"?, "max_transitions"?, "gate_answers"? }` |
| `POST .../open-factory/trigger` | `ProjectManage` | `{ "bundle", "provider", "event", "payload"?, "webhook_name"?, "auth_token"?, "signature_header"?, "raw_body"?, "provider_config"?, "sandbox_mode"?, "run_scorers"?, "max_transitions"?, "gate_answers"? }` (`deny_unknown_fields`) |

---

## Formal Verification & Testing

- **12 Z3 SMT-LIB2 Proofs (`9a`–`9l`):** [`formal/proof_09_open_factory.smt2`](../formal/proof_09_open_factory.smt2) proves foreman exclusivity, acyclic worker containment, finite reachability to `end`, bounded transition termination, scorer isolation from `workerDefaults`, non-removable factory hooks, 3-branch human gate semantics, webhook credential-header & auth fail-closed safety, scorer pass/fail partitioning, benchmark task bijection & SHA pinning, shared-component non-escalation, and joint non-vacuity. See [Formal Verification & CI/CD Evidence](./design/formal-verification-and-evidence.md).
- **Deterministic & Live E2E Tests:**
  - `crates/cobordum-cli/tests/integration_open_factory.rs` exercises full HTTP + CLI validation, blueprints, human gates, scorers, hooks (`onAsk: deny` and `fail_run`), webhooks, and benchmarks against deterministic mocks.
  - `crates/cobordum-cli/tests/e2e_ollama_live.rs` runs live local Ollama E2E tests (`e2e_ollama_open_factory_blueprint_gate_and_scorers` and `e2e_ollama_open_factory_benchmark_suite`) via `make e2e-ollama`.
