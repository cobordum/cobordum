# Building Automated Software Factories with Cobordum

> [Documentation Index](./README.md) · [Getting Started](./getting-started.md) · [Creating & Running Agents](./agents.md) · [Multi-Agent Swarms](./swarms.md) · [Multiple Installations & Machines](./multi-installation.md) · [Evals & Self-Recursive Learning](./evals-and-learning.md)

A **Software Factory** in Cobordum is not a rigid, hard-coded workflow plugin — it is an automated engineering delivery pipeline **composed from Cobordum's built-in, formally verified primitives**:

- **Declarative Swarms (`version: v1`)** for DAG-ordered stages (`depends_on`), peer reviews (`peers`), and reusable `config_file:` modules
- **Bounded Subagent Pools** (`subagents.<key>.max_instances`, `max_subagents`, `max_depth`) for parallel implementation and triage
- **Shared Virtual Memory Stores (`/memory/<store>/...`)** with per-agent `read` / `read_write` access control
- **GitHub PR, Slack, and Discord Integrations + `git_credentials`** for repository access, PR webhooks, and interactive human approvals
- **MCP Servers** for connecting issue trackers, CI runners, security scanners, and artifact registries
- **Human-in-the-Loop Approvals (`always_ask`), Guardrail Policies, and Hierarchical USD Budgets**
- **5-Field Cron Triggers, Event Webhooks, and OpenTelemetry Exporters** (`otel`, `langfuse`, `braintrust`, `langsmith`)
- **Behavior Eval Suites (`cobordum eval run`) and Bounded Self-Recursive Learning (`POST .../learning-cycles`)**
- **Dual-Sandbox Isolation (`dual_sandbox`) and Tamper-Evident PQC Audit Verification (`cobordum audit-verify`)**

> **Related guides:** [Creating & Running Agents](./agents.md) · [Multi-Agent Swarms](./swarms.md) · [Open Factory Spec (OFS v0.2.0)](./open-factory-spec.md) · [Evals & Self-Recursive Learning](./evals-and-learning.md) · [Multiple Installations & Machines](./multi-installation.md) · [Security & Dual-Sandbox Design](./design/security-and-dual-sandbox.md)

## Table of Contents

- [Architecture of a Cobordum Software Factory](#architecture-of-a-cobordum-software-factory)
- [Pattern 1: Spec → Implement → Security/QA Review → Release Swarm](#pattern-1-spec--implement--securityqa-review--release-swarm)
- [Pattern 2: Event-Driven GitHub PR & Scheduled Factory Automation](#pattern-2-event-driven-github-pr--scheduled-factory-automation)
- [Pattern 3: Quality-Gated & Self-Improving Factory](#pattern-3-quality-gated--self-improving-factory)
- [Pattern 4: Hardening Autonomous Factories for Production](#pattern-4-hardening-autonomous-factories-for-production)
- [Operational Gotchas](#operational-gotchas)

---

## Architecture of a Cobordum Software Factory

```mermaid
flowchart LR
    Trigger["Triggers: GitHub PR Webhook / Cron Schedule / CLI / API"] --> Arch["1. architect<br/>(writes spec.md)"]
    Arch --> Impl["2. implementer<br/>(+ module_worker x3 pool)<br/>(writes implementation.md)"]
    Impl --> Sec["3a. security_reviewer<br/>(read-only memory)"]
    Impl --> QA["3b. qa_verifier<br/>(read-only memory)"]
    Sec --> Rel["4. release_coordinator<br/>(GO / NO-GO brief)"]
    QA --> Rel

    Mem[("Shared Virtual Memory<br/>/memory/factory-workspace")]
    Arch -. "read_write" .-> Mem
    Impl -. "read_write" .-> Mem
    Sec -. "read" .-> Mem
    QA -. "read" .-> Mem
    Rel -. "read" .-> Mem

    Impl -. "always_ask approval" .-> Human["Human Approver<br/>(API / Slack / Discord)"]
    Rel --> Obs["Event Webhooks & OTel<br/>(Langfuse / Braintrust / LangSmith)"]
    Rel --> Audit["SHA3-256 + Ed25519/ML-DSA-65<br/>Audit Ledger"]
```

---

## Pattern 1: Spec → Implement → Security/QA Review → Release Swarm

### Full 5-Agent Software Factory Pipeline

[`examples/swarm-software-factory.yaml`](../examples/swarm-software-factory.yaml) implements a complete 5-agent factory running in `sandbox_mode: dual_sandbox` over a shared `factory-workspace` virtual memory store:

1. **`architect`** (stage 1, `read_write` on `factory-workspace`): turns product requirements into `/memory/factory-workspace/spec.md` with API contracts and acceptance criteria.
2. **`implementer`** (`depends_on: [architect]`, `read_write` on `factory-workspace`): reads `spec.md`, fans out independent work slices to a bounded **`module_worker`** subagent pool (`max_instances: 3`, `max_subagents: 3`, `max_depth: 1`), gates `run_command` behind `permission.mode: always_ask`, and writes `/memory/factory-workspace/implementation.md`.
3. **`security_reviewer`** (`depends_on: [implementer]`, `peers: [implementer]`, `read`-only on `factory-workspace`): audits spec + implementation for auth, tenancy, and secret-handling flaws and outputs a `PASS/FAIL` verdict.
4. **`qa_verifier`** (`depends_on: [implementer]`, `peers: [implementer, security_reviewer]`, `read`-only on `factory-workspace`): verifies every acceptance criterion against test cases and outputs a `PASS/FAIL` verdict.
5. **`release_coordinator`** (`entrypoint`, `depends_on: [security_reviewer, qa_verifier]`, `peers: [architect, implementer, security_reviewer, qa_verifier]`, `read`-only): synthesizes all stages into a final `GO / NO-GO` release readiness brief.

Guardrail bounds are declared directly on the swarm under `limits:`:
- `max_total_agents: 12`
- `max_depth: 2`
- `max_messages_per_agent: 48`
- `timeout_seconds: 600`

### Modular Composition with `config_file:`

Rather than duplicating worker agent configs across multiple factory pipelines, extract reusable agent definitions into standalone YAML files and reference them via `config_file:`.

[`examples/swarm-modular-factory.yaml`](../examples/swarm-modular-factory.yaml) composes [`examples/agent-factory-worker.yaml`](../examples/agent-factory-worker.yaml) as its `builder` stage alongside an inline `reviewer` stage:

```yaml
agents:
  builder:
    role: builder
    config_file: agent-factory-worker.yaml
    initial_message: >-
      Draft a concise implementation plan for adding a /health-summary endpoint and save it to
      /memory/factory-workspace/implementation.md.

  reviewer:
    role: reviewer
    depends_on: [builder]
    peers: [builder]
    # ... inline reviewer config with read-only memory access ...
```

When running remotely via HTTP API (`POST .../swarms/run`), the CLI automatically bundles any `config_file` paths into the `external_configs` map so the server compiles and hashes the full swarm deterministically.

### Attaching MCP Servers & Sandbox Pools to Factory Agents

Any agent inside a factory swarm (inline or loaded via `config_file:`) can also attach external **MCP servers** (e.g., an issue tracker, CI runner, or vulnerability scanner) and **sandbox machine pools** directly in its Agent YAML (see [Creating & Running Agents](./agents.md) and [Multiple Installations & Machines](./multi-installation.md#attaching-machines--pools-in-agent-yaml-machine_sources)):

```yaml
mcp:
  ci_runner:
    url: https://mcp.ci.example.com/mcp
    auth:
      type: bearer
      secret_id: sec_...
    permission:
      mode: always_ask
machine_sources:
  - machine_pool_name: e2b-prod-pool
    max_machines: 3
    delete_after_idle_minutes: 15
```

### Exact Validation & Execution Commands

```bash
# 1. Validate both manifests offline (checks schema, DAG acyclicity, tool compilation, limits)
cobordum swarm validate examples/swarm-software-factory.yaml --json
cobordum swarm validate examples/swarm-modular-factory.yaml --json

# 2. Run locally (ephemeral SQLite + local Ollama)
cobordum swarm run examples/swarm-software-factory.yaml \
  --ephemeral \
  -m "Add an idempotency-key header check to POST /orders with unit and integration tests."

# 3. Run the modular factory locally
cobordum swarm run examples/swarm-modular-factory.yaml --ephemeral

# 4. Run against a remote Cobordum server
cobordum swarm run examples/swarm-software-factory.yaml \
  --url "${COBORDUM_URL}" \
  --token "${COBORDUM_TOKEN}" \
  --org "${COBORDUM_ORG}" \
  --project "${COBORDUM_PROJECT}" \
  -m "Implement rate-limited webhook retry backoff." \
  --json
```

> **Note on shell execution:** `run_command` is disabled by default on local workers unless `--allow-local-exec` (or `COBORDUM_ALLOW_LOCAL_HOST_EXEC=1`) is explicitly set, and executes locally on the worker host subject to `always_ask` approvals and built-in guardrail checks (see [Multiple Installations & Machines](./multi-installation.md#important-implementation-boundary-what-cobordum-daemon-executes-today-vs-run_command)).

---

## Pattern 2: Event-Driven GitHub PR & Scheduled Factory Automation

Real software factories react continuously to pull requests, schedule nightly security/dependency audits, notify humans for approvals in Slack/Discord, and stream telemetry to external observability platforms.

All `curl` payloads below match the live HTTP API contract (see [`api/openapi/openapi.yaml`](../api/openapi/openapi.yaml)).

### 2A. GitHub PR Integration & `git_credentials`

**1. Create and configure a `github_pr` integration on your factory project:**

```bash
# Create the integration record
curl -sS -X POST "${COBORDUM_URL}/api/v1/orgs/${COBORDUM_ORG}/projects/${COBORDUM_PROJECT}/integrations" \
  -H "Authorization: Bearer ${COBORDUM_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "github-factory",
    "kind": "github_pr",
    "settings": {"default_branch": "main"}
  }'
# Returns {"integration": {"id": "itg_...", ...}}

# Connect GitHub App credentials (creates encrypted project secret of kind github_app_credentials)
curl -sS -X POST "${COBORDUM_URL}/api/v1/orgs/${COBORDUM_ORG}/projects/${COBORDUM_PROJECT}/integrations/itg_.../github-setup" \
  -H "Authorization: Bearer ${COBORDUM_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "installation_id": 12345678,
    "credentials": {
      "app_id": "98765",
      "private_key": "-----BEGIN RSA PRIVATE KEY-----\n...\n-----END RSA PRIVATE KEY-----",
      "webhook_secret": "whsec_your_github_hmac_secret"
    },
    "repositories": [{"id": 424242, "full_name": "acme/payments-service"}]
  }'
```

**2. Subscribe a factory agent to PR events (`discussion_comment`, `review_comment`, `commit`):**

> [!IMPORTANT]
> Inbound GitHub webhook dispatch requires a concrete **`agent_id` (`agt_...`)** on the subscription. Subscriptions specifying only `agent_profile_id` without `agent_id` are skipped during inbound webhook delivery (`dispatched: 0`). Launch your long-lived PR triage agent first (or create an `AgentProfile` and launch an agent from it — see [Creating & Running Agents](./agents.md)), then bind its `agent_id` below:

```bash
curl -sS -X POST "${COBORDUM_URL}/api/v1/orgs/${COBORDUM_ORG}/projects/${COBORDUM_PROJECT}/integrations/itg_.../subscriptions" \
  -H "Authorization: Bearer ${COBORDUM_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "agent_id": "agt_...",
    "agent_profile_id": "aprf_...",
    "event_kinds": ["discussion_comment", "review_comment", "commit"],
    "conversation_kind": "github_repository",
    "conversation_key": "acme/payments-service"
  }'
```

Point your GitHub App / repository webhook to **`POST ${COBORDUM_URL}/api/integrations/github/events`**. Cobordum verifies the HMAC-SHA256 signature (`X-Hub-Signature-256`) against the integration's encrypted `webhook_secret` (or `GITHUB_WEBHOOK_SECRET` fallback for integrations without a per-integration secret), deduplicates by `X-GitHub-Delivery`, maps `issue_comment` -> `discussion_comment`, `pull_request_review_comment` -> `review_comment`, and `push`/`pull_request` -> `commit`, and dispatches matching events to subscribed agents.

**3. Attach least-privilege `git_credentials` in Agent YAML:**

```yaml
version: v1
instruction: "Review incoming PRs and inspect repository history safely."
model:
  provider_config: openai-prod
  name: gpt-4.1
git_credentials:
  integration: github-factory
  repository_ids:
    - 424242
  read_only: true
```

> Subagents spawned from this agent automatically have `git_credentials` stripped during child config derivation so delegated workers cannot exfiltrate repository credentials.

### 2B. Slack & Discord Human Approval Notifications

Both `slack_thread` and `discord_thread` integrations declare `supports_interaction_handler: true`, allowing operators to resolve pending `always_ask` tool approvals (`AgentInteraction`, `int_...`) directly from interactive buttons.

> [!IMPORTANT]
> **Mandatory Approver Authorization:** External webhook approvals fail closed with **`403 Forbidden`** unless the clicking Slack/Discord user ID is explicitly authorized in one of two ways:
> 1. **Mapped Project Actor:** Upsert an actor via `PUT /api/v1/orgs/{orgID}/projects/{projectID}/actors` linking `external_id` (the Slack/Discord user ID) to `metadata.cobordum_user_id` (`usr_...`) for a Cobordum `User` holding `AgentOperate` on the project; **OR**
> 2. **Allowlisted Approver IDs:** Include the external user ID in `integration.settings.allowed_approver_ids` on an integration configured by a **human `User` principal** (not an Org API key), whose `configured_by_user_id` holds `AgentOperate`.

```bash
# Optional: Map a Slack/Discord user ID to a Cobordum user with AgentOperate
curl -sS -X PUT "${COBORDUM_URL}/api/v1/orgs/${COBORDUM_ORG}/projects/${COBORDUM_PROJECT}/actors" \
  -H "Authorization: Bearer ${COBORDUM_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "kind": "external",
    "external_id": "U0123456789",
    "display_name": "On-Call Release Lead",
    "metadata": {"cobordum_user_id": "usr_..."}
  }'

# Slack: Create integration (including allowed_approver_ids if not using Actor mapping)
curl -sS -X POST "${COBORDUM_URL}/api/v1/orgs/${COBORDUM_ORG}/projects/${COBORDUM_PROJECT}/integrations" \
  -H "Authorization: Bearer ${COBORDUM_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "slack-factory-ops",
    "kind": "slack_thread",
    "settings": {
      "channel": "C01234567",
      "allowed_approver_ids": ["U0123456789"]
    }
  }'

# Slack: Configure App credentials (run as a User principal, not an Org API key, if using allowed_approver_ids)
curl -sS -X POST "${COBORDUM_URL}/api/v1/orgs/${COBORDUM_ORG}/projects/${COBORDUM_PROJECT}/integrations/itg_SLACK.../slack-setup" \
  -H "Authorization: Bearer ${COBORDUM_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "credentials": {
      "access_token": "xoxb-...",
      "client_id": "111.222",
      "client_secret": "slack_client_secret",
      "signing_secret": "slack_signing_secret"
    }
  }'

# Discord: Create and configure a discord_thread integration
curl -sS -X POST "${COBORDUM_URL}/api/v1/orgs/${COBORDUM_ORG}/projects/${COBORDUM_PROJECT}/integrations" \
  -H "Authorization: Bearer ${COBORDUM_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "discord-factory-ops",
    "kind": "discord_thread",
    "settings": {
      "application_id": "123456789012345678",
      "allowed_approver_ids": ["987654321098765432"]
    }
  }'

curl -sS -X POST "${COBORDUM_URL}/api/v1/orgs/${COBORDUM_ORG}/projects/${COBORDUM_PROJECT}/integrations/itg_DISCORD.../setup" \
  -H "Authorization: Bearer ${COBORDUM_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "credentials": {
      "public_key": "<64-char-hex-discord-ed25519-public-key>",
      "bot_token": "<discord-bot-token>"
    }
  }'
```

Configure webhook endpoints in your provider consoles:
- **Slack Events:** `POST ${COBORDUM_URL}/api/integrations/slack/events` (HMAC-SHA256 verified)
- **Slack Interactive Actions:** `POST ${COBORDUM_URL}/api/integrations/slack/actions` (resolves `int_...` interactions when `action_id` or `value` encodes the `interaction_id` and `decision`)
- **Discord Interactions Endpoint:** `POST ${COBORDUM_URL}/api/integrations/discord/<APPLICATION_ID>/interactions` (Ed25519 signature verified against the integration's `public_key` or `DISCORD_PUBLIC_KEY` fallback)

### 2C. Scheduled Nightly Audits (`cron-triggers`)

Create a standard **5-field cron expression** (`minute hour dom month dow`) with an explicit **IANA timezone** (rejects `TZ=`, `CRON_TZ=`, and `Local`). Message templates support sandboxed interpolation of `{{.trigger.name}}`, `{{.trigger.fired_at}}`, `{{.trigger.last_fired_at}}`, and `{{.trigger.local_date}}` (max 64 KiB):

```bash
curl -sS -X POST "${COBORDUM_URL}/api/v1/orgs/${COBORDUM_ORG}/projects/${COBORDUM_PROJECT}/cron-triggers" \
  -H "Authorization: Bearer ${COBORDUM_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "nightly-dependency-security-audit",
    "schedule": "0 2 * * 1-5",
    "timezone": "America/New_York",
    "message_template": "Run {{.trigger.name}} for {{.trigger.local_date}} (fired {{.trigger.fired_at}}). Audit Cargo.lock/package-lock.json advisories and write findings to /memory/factory-workspace/audit-{{.trigger.local_date}}.md.",
    "target": {
      "type": "profile",
      "agent_profile_id": "aprf_...",
      "agent_name": "nightly-security-auditor"
    }
  }'
```

`target` supports three tagged variants:
- `{"type": "profile", "agent_profile_id": "aprf_...", "agent_name": "..."}` — launches a fresh agent from the profile's current config on each tick.
- `{"type": "agent", "agent_id": "agt_...", "delivery_mode": "queued"}` (or `"steering"`) — sends a rendered message to an existing long-lived agent.
- `{"type": "integration", "integration_id": "itg_...", "agent_profile_id": "aprf_...", "settings": {}}` — dispatches to a connected integration.

You can also manually trigger any schedule on demand via `POST .../cron-triggers/{cronTriggerID}/run`.

### 2D. Event Webhooks & OpenTelemetry Exporters

**Event Webhooks** subscribe to any subset of Cobordum's 5 event types (`agent_input`, `model_output`, `tool_result`, `context_checkpoint`, `tool_call_update`) scoped to `project`, `profile`, or `agent`:

```bash
curl -sS -X POST "${COBORDUM_URL}/api/v1/orgs/${COBORDUM_ORG}/projects/${COBORDUM_PROJECT}/event-webhooks" \
  -H "Authorization: Bearer ${COBORDUM_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "scope_type": "project",
    "url": "https://ci.example.com/webhooks/cobordum",
    "event_types": ["agent_input", "model_output", "tool_result", "context_checkpoint", "tool_call_update"],
    "signing_secret_id": "sec_WEBHOOK_HMAC..."
  }'
```

**OpenTelemetry Exporters** support 4 variants (`otel`, `langfuse`, `braintrust`, `langsmith`), 2 encodings (`protobuf`, `json`), and 4 auth kinds (`none`, `bearer_token`, `api_key_header`, `basic`):

> **Encoding rule:** `braintrust` and `langsmith` **only accept `"encoding": "protobuf"`**. (`otel` and `langfuse` accept either `protobuf` or `json`.)

```bash
# Example: Export 100% of factory spans to Langfuse (JSON or Protobuf)
curl -sS -X POST "${COBORDUM_URL}/api/v1/orgs/${COBORDUM_ORG}/projects/${COBORDUM_PROJECT}/otel-exporters" \
  -H "Authorization: Bearer ${COBORDUM_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "factory-langfuse-traces",
    "endpoint_url": "https://cloud.langfuse.com/api/public/otel/v1/traces",
    "variant": "langfuse",
    "encoding": "protobuf",
    "auth_kind": "basic",
    "credential_secret_id": "sec_LANGFUSE...",
    "sample_percent": 100.0
  }'

# Example: Export to LangSmith (MUST use protobuf encoding)
curl -sS -X POST "${COBORDUM_URL}/api/v1/orgs/${COBORDUM_ORG}/projects/${COBORDUM_PROJECT}/otel-exporters" \
  -H "Authorization: Bearer ${COBORDUM_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "factory-langsmith-traces",
    "endpoint_url": "https://api.smith.langchain.com/otel/v1/traces",
    "variant": "langsmith",
    "encoding": "protobuf",
    "auth_kind": "api_key_header",
    "credential_secret_id": "sec_LANGSMITH...",
    "sample_percent": 50.0
  }'
```

---

## Pattern 3: Quality-Gated & Self-Improving Factory

Before promoting any prompt or configuration change into your production software factory, run a deterministic behavior evaluation suite — and optionally let Cobordum refine worker instructions via bounded, eval-gated self-recursive learning.

### Gating Factory Configs in CI with `cobordum eval run`

[`examples/eval-software-factory.yaml`](../examples/eval-software-factory.yaml) enforces a `100%` pass threshold across deterministic tool-use, latency, token-cap, and secret non-leakage assertions (`tool_invoked`, `tool_not_invoked`, `not_contains`, `max_latency_ms`, `max_tokens`):

```bash
# Run locally in CI against Ollama or a configured provider
cobordum eval run examples/agent-factory-worker.yaml \
  --suite examples/eval-software-factory.yaml \
  --ephemeral \
  --json

# Or run against a remote Cobordum server
cobordum eval run examples/agent-factory-worker.yaml \
  --suite examples/eval-software-factory.yaml \
  --url "${COBORDUM_URL}" \
  --token "${COBORDUM_TOKEN}" \
  --org "${COBORDUM_ORG}" \
  --project "${COBORDUM_PROJECT}" \
  --json
```

### Bounded Self-Recursive Learning via HTTP API

> **CLI note:** Self-recursive learning cycles run exclusively via the HTTP API (`POST .../learning-cycles`). There is no `cobordum learn` CLI subcommand.

Once your factory's eval suite is registered via `POST /api/v1/orgs/{orgID}/projects/{projectID}/eval-suites` (targeting an existing `acfg_...` config), trigger a bounded learning cycle against it:

```bash
curl -sS -X POST "${COBORDUM_URL}/api/v1/orgs/${COBORDUM_ORG}/projects/${COBORDUM_PROJECT}/learning-cycles" \
  -H "Authorization: Bearer ${COBORDUM_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "eval_suite_id": "<SUITE_UUID>",
    "sandbox_mode": "dual_sandbox",
    "policy": {
      "max_recursion_depth": 3,
      "min_improvement_delta_pct": 5,
      "target_score_pct": 100,
      "require_eval_gate": true,
      "lesson_memory_store": "factory-workspace"
    }
  }'
```

Every learning cycle enforces strict formal safety invariants: bounded recursion depth (`1..=5`), mandatory eval gating (`require_eval_gate: true`), zero permission weakening (no newly added tools, re-enabled disabled tools, weakened permission modes, new writable memory stores, or new MCP servers), automatic rollback on any regression or contract violation, and distilled lessons written to `/memory/<lesson_memory_store>/lessons/gen-<N>.md`. For the full eval suite creation schema, assertion kinds, and learning-cycle lifecycle, see [Evals & Self-Recursive Learning](./evals-and-learning.md).

---

## Pattern 4: Hardening Autonomous Factories for Production

Before running a software factory unattended against production repositories, layer all five defense-in-depth controls:

### 1. Dual-Sandbox Isolation (`sandbox_mode: dual_sandbox`)

Declare `sandbox_mode: dual_sandbox` in your swarm YAML (or deploy with `deploy/k8s/overlays/production`, which sets `COBORDUM_SANDBOX_MODE=dual` and splits workers into `cobordum-llm-worker` [Zone A] and `cobordum-exec-worker` [Zone B]).
- Zone A reasons with the LLM and produces canonical execution intents, holding **zero** execution/skill/OAuth KEKs and **zero** local shell, machine pool, MCP, or web adapters.
- Zone B verifies hybrid post-quantum `Ed25519+ML-DSA-65` execution grants and executes tools, holding **zero** LLM provider API keys.

### 2. Least-Privilege Tool Permissions (`always_ask` / `always_deny`)

In every factory agent YAML:
- Set `permission.mode: always_ask` on side-effecting tools such as `run_command`.
- Set `enabled: false` and `permission.mode: always_deny` on destructive infrastructure tools such as `delete_machine`.
- Give reviewer and release-coordinator agents `access: read` (never `read_write`) on shared memory stores.

### 3. Built-In Guardrail Policy

Cobordum evaluates text and tool guardrails on every turn — blocking or requiring approval on dangerous shell commands (`cmd.root_wipe`, `cmd.curl_pipe_shell`, `cmd.imds_access`, etc.), redacting leaked secrets and PII (`secret.*`, `pii.*`), tainting prompt-injection inputs as `untrusted`, enforcing domain allowlists/blocklists on `web_fetch`, and breaking runaway tool loops (`max_tool_calls_per_turn`, `max_consecutive_tool_errors`). See [Creating & Running Agents](./agents.md) for the full rule catalog and configuration options.

### 4. Hard USD Spend Ceilings (`budgets`)

Attach `org`, `project`, `profile`, and per-`agent` USD budgets (`day` / `week` / `month` / `lifetime`) via `POST /api/v1/orgs/{orgID}/budgets` so a runaway PR loop or nightly audit stops cleanly with a `budget_reached` error instead of burning unbounded LLM spend.

### 5. Tamper-Evident PQC Audit Verification (`cobordum audit-verify`)

Every RBAC change, secret access, approval decision, and tool execution appends to Cobordum's SHA3-256 hash-chained audit ledger with periodic `Ed25519+ML-DSA-65` signed checkpoints. Verify ledger integrity continuously from CI or a read-only auditor pod without ever giving the auditor the signing seed:

```bash
# Export public key bundle once from the control plane
curl -fsSL "${COBORDUM_URL}/api/v1/pqc/public-keys" -o /tmp/pqc-pubkeys.json

# Verify SHA3-256 chain + PQC checkpoint signatures read-only
cobordum audit-verify \
  --database-url "${COBORDUM_DATABASE_URL}" \
  --pqc-public-key-file /tmp/pqc-pubkeys.json

# Or trigger checkpoint + verification over HTTP (requires org:admin / OrgManage)
curl -sS -X POST "${COBORDUM_URL}/api/v1/orgs/${COBORDUM_ORG}/audit-logs/verify" \
  -H "Authorization: Bearer ${COBORDUM_TOKEN}"
```

---

## Operational Gotchas

- **Parallel subagent memory writes & CAS:** Virtual memory overwrites enforce optimistic concurrency (`expected_digest` / `force`). When fanning out parallel `module_worker` subagents over a shared store like `factory-workspace`, assign each worker a **disjoint file path** (e.g., `/memory/factory-workspace/modules/<slice>.md`) and let the parent `implementer` synthesize them into `/memory/factory-workspace/implementation.md` to avoid write conflicts.
- **Unattended `always_ask` pauses & local shell execution:** When a factory agent invokes `run_command` under `permission.mode: always_ask`, the turn pauses in an open interaction (`int_...`) until an authorized human resolves it via API (`POST .../interactions/{interactionID}/resolve`) or an authorized Slack/Discord webhook approver (see [Pattern 2B](#2b-slack--discord-human-approval-notifications)). Additionally, worker-host `run_command` execution requires explicitly opting in with `--allow-local-exec` or `COBORDUM_ALLOW_LOCAL_HOST_EXEC=1`.

---

## Next Steps

- Inspect the full runnable factory manifests in [`examples/swarm-software-factory.yaml`](../examples/swarm-software-factory.yaml), [`examples/swarm-modular-factory.yaml`](../examples/swarm-modular-factory.yaml), [`examples/agent-factory-worker.yaml`](../examples/agent-factory-worker.yaml), [`examples/eval-software-factory.yaml`](../examples/eval-software-factory.yaml), and the portable Open Factory Spec v0.2.0 directory in [`examples/open-factory/`](../examples/open-factory/).
- Read [Open Factory Spec (OFS v0.2.0)](./open-factory-spec.md) to run directory-based OFS blueprints, human gates, scorers, webhooks, and comparative benchmarks with `cobordum factory`.
- Read [Evals & Self-Recursive Learning](./evals-and-learning.md) for all eval assertion kinds and rubric scoring.
- Review Cobordum's 67 Z3 formal safety proofs in [Formal Verification & CI/CD Evidence](./design/formal-verification-and-evidence.md).
