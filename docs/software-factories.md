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
cobordum swarm run examples/swarm-software-factory.yaml --ephemeral

# 3. Run the modular factory locally
cobordum swarm run examples/swarm-modular-factory.yaml --ephemeral

# 4. Run against a remote Cobordum server
cobordum swarm run examples/swarm-software-factory.yaml \
  --url "${COBORDUM_URL}" \
  --token "${COBORDUM_TOKEN}" \
  --org "${COBORDUM_ORG}" \
  --project "${COBORDUM_PROJECT}" \
  --json
```

To build another feature, change the `initial_message` of the `architect` in a copy of the manifest. The `-m` option reaches only the `entrypoint`, which is the release coordinator here and runs last.

> A factory agent with machine sources sends `run_command` to a granted, connected daemon. Untargeted commands without machine sources require explicit host execution via `--allow-local-exec` or `COBORDUM_ALLOW_LOCAL_HOST_EXEC=1`. The same approval and guardrail checks apply to both paths. See [Multiple Installations & Machines](./multi-installation.md#important-implementation-boundary-what-cobordum-daemon-executes-today-vs-run_command).

---

## Pattern 2: Event-Driven GitHub PR & Scheduled Factory Automation

Real software factories react continuously to pull requests, schedule nightly security/dependency audits, notify humans for approvals in Slack/Discord, and stream telemetry to external observability platforms.

All `curl` payloads below match the live HTTP API contract (see [`api/openapi/openapi.yaml`](../api/openapi/openapi.yaml)).

### 2A. GitHub PR Integration & `git_credentials`

**1. Create and configure a `github_pr` integration on your factory project.**

Use existing provider credentials. Manual setup stores them in an encrypted project secret. A connected record means local configuration succeeded. Guided provider registration, OAuth setup and installation inspection return HTTP 503 until a provider exchange is implemented. Pass the current `setup_revision` as `expected_setup_revision` to reject stale changes. A conflict returns HTTP 409.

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
> A subscription requires a live `agent_id` in the same project. Launch the agent first, optionally from a profile. Omit `agent_profile_id` from the subscription. Repeating the same attachment returns the existing subscription ID.

```bash
curl -sS -X POST "${COBORDUM_URL}/api/v1/orgs/${COBORDUM_ORG}/projects/${COBORDUM_PROJECT}/integrations/itg_.../subscriptions" \
  -H "Authorization: Bearer ${COBORDUM_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "agent_id": "agt_...",
    "event_kinds": ["discussion_comment", "review_comment", "commit"],
    "conversation_kind": "github_repository",
    "conversation_key": "acme/payments-service"
  }'
```

To follow one pull request, replace `conversation_kind` and `conversation_key` with `"conversation": {"repository_id": "424242", "pull_request": 7}`. Configure the provider to send events to `POST ${COBORDUM_URL}/api/integrations/github/events`. Cobordum checks `X-Hub-Signature-256` using the encrypted `webhook_secret`. An installation ID or repository ID configured in settings must match the delivery. Events map from `issue_comment` to `discussion_comment`, `pull_request_review_comment` to `review_comment`, and `push` or `pull_request` to `commit`.

The input and its deduplication record commit together. Retries with the same provider delivery ID enqueue at most one untrusted input per integration and agent. If one agent's queue is full, HTTP 503 allows the provider to retry the remaining recipients. The global `GITHUB_WEBHOOK_SECRET` and `SLACK_SIGNING_SECRET` apply only to integrations without dedicated credentials. Use separate credentials per tenant or constrain the shared key by installation and workspace IDs. Keep insecure development defaults disabled in production.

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

Slack and Discord callbacks can resolve open permission requests when your provider sends the interaction ID and an explicit allow or deny action. These examples configure callback handling. They do not create provider apps or send buttons.

> [!IMPORTANT]
> A signed action must identify a single matching integration and an external user in `settings.allowed_approver_ids`. A human user must configure that list. The server records the user separately and checks current project management and agent operation permissions when the action arrives. Actor metadata and caller-supplied user IDs confer no authority. After upgrading, a current project manager must save legacy approver lists again, for example through `PUT .../integrations/{integrationID}` with the complete settings object. Save an empty list to revoke delegation.

```bash
# Create a Slack integration as a project manager
curl -sS -X POST "${COBORDUM_URL}/api/v1/orgs/${COBORDUM_ORG}/projects/${COBORDUM_PROJECT}/integrations" \
  -H "Authorization: Bearer ${COBORDUM_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "slack-factory-ops",
    "kind": "slack_thread",
    "settings": {
      "team_id": "T01234567",
      "channel": "C01234567",
      "allowed_approver_ids": ["U0123456789"]
    }
  }'

# Configure the existing Slack app credentials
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
- **Slack Events:** `POST ${COBORDUM_URL}/api/integrations/slack/events` (HMAC-SHA256 verified). A new message starts one turn, even if Slack also reports it as a mention. Edits, deletions, channel notices, messages without text and the app's own posts are acknowledged and ignored.
- **GitHub Events:** `POST ${COBORDUM_URL}/api/integrations/github/events` (HMAC-SHA256 verified). New comments, pushes, and pull requests that are opened, reopened, updated or marked ready start a turn. Edits, deletions, labels and other changes are acknowledged and ignored, and so are comments that the integration's own GitHub App (`app_id`) wrote. GitHub names the app only in issue comments. To recognize its review comments too, set `app_slug` in the integration settings to the name in the app's URL. With an access token instead of an app, its own comments cannot be recognized.
- **Slack Interactive Actions:** `POST ${COBORDUM_URL}/api/integrations/slack/actions` (resolves `int_...` interactions when `action_id` or `value` encodes the `interaction_id` and `decision`)
- **Discord Interactions Endpoint:** `POST ${COBORDUM_URL}/api/integrations/discord/<APPLICATION_ID>/interactions` (Ed25519 signature verified against the integration's `public_key` or `DISCORD_PUBLIC_KEY` fallback)

Set `team_id` on Slack integrations, and `installation_id` or `repository_id` on GitHub integrations. Callbacks are then checked against the keys of the integrations they name. All other callbacks share a limit of 60 per minute for each provider, and get 429 above it.

### 2C. Scheduled Nightly Audits (`cron-triggers`)

Create a standard **5-field cron expression** (`minute hour dom month dow`) with an explicit **IANA timezone** (rejects `TZ=`, `CRON_TZ=`, and `Local`). Message templates support sandboxed interpolation of `{{.trigger.name}}`, `{{.trigger.fired_at}}`, `{{.trigger.last_fired_at}}`, and `{{.trigger.local_date}}` (max 64 KiB):

```bash
curl -sS -X POST "${COBORDUM_URL}/api/v1/orgs/${COBORDUM_ORG}/projects/${COBORDUM_PROJECT}/cron-triggers" \
  -H "Authorization: Bearer ${COBORDUM_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "nightly-dependency-security-audit",
    "cron": "0 2 * * 1-5",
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

The example runs Monday through Friday. Sunday is 0 or 7. When both the day of month and day of week are restricted, matching either is enough. An occurrence during a skipped local hour is absent. A repeated local hour can fire twice at different UTC instants. The older field name `schedule` is also accepted.

Run a trigger immediately with `POST .../cron-triggers/{cronTriggerID}/run`. This works while disabled and preserves the scheduled deadline, including an overdue one. Supply an `Idempotency-Key` on create or run and reuse that key when retrying the same request. The key is scoped to the caller, project and operation.

A maintenance worker combines overdue occurrences into one firing for the oldest missed time. The next deadline is calculated from the current time. Admission commits the trigger, any new profile agent and its queue entry together. If the backlog is full, the same scheduled occurrence remains due.

Integration runs return `queued` when their delivery is saved. Configure the receiving URL (`webhook_url` or `endpoint_url`) and credentials on the connected Slack or Discord integration. The trigger's `settings` object supplies action parameters. Editing or disabling the trigger after acceptance leaves that occurrence intact. The receiver should deduplicate retries by `Webhook-Id`. Inspect `last_run` for the latest delivery and `failure_report` for failures before admission. A receiver accepting delivery does not establish that work it starts has finished.

### 2D. Event Webhooks & OpenTelemetry Exporters

**Event Webhooks** subscribe to any subset of Cobordum's 5 event types (`agent_input`, `model_output`, `tool_result`, `context_checkpoint`, `tool_call_update`) scoped to `project`, `profile`, or `agent`:

```bash
curl -sS -X POST "${COBORDUM_URL}/api/v1/orgs/${COBORDUM_ORG}/projects/${COBORDUM_PROJECT}/event-webhooks" \
  -H "Authorization: Bearer ${COBORDUM_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "scope": {"type": "project"},
    "url": "https://ci.example.com/webhooks/cobordum",
    "event_types": ["agent_input", "model_output", "tool_result", "context_checkpoint", "tool_call_update"],
    "signing_secret_id": "sec_WEBHOOK_HMAC..."
  }'
```

New subscriptions using `scope` receive `{"event": "agent_input", "data": {...}}`. Existing subscriptions and requests using the older `scope_type` field default to a raw event. Set `payload_format` to `envelope` or `raw` on creation to choose explicitly. The signing key is the UTF-8 `value` of a project-accessible generic secret. Verify `Webhook-Signature` as `v1,` followed by the Base64 HMAC-SHA256 of `Webhook-Id.Webhook-Timestamp.<exact body bytes>`, using the corresponding header values and literal periods.

An agent event and its matching webhook jobs commit together. A tool call's state change also commits with its `tool_call_update` jobs. Turn completion and any sampled trace jobs share a transaction. The first attempt starts after commit. A maintenance worker can pick up saved jobs if the publisher stops. The live SSE copy of a tool update is still best effort.

Each delivery gets at most three attempts with the same webhook ID or trace and span IDs. Transport errors and HTTP 408, 425, 429 or 5xx schedule retries after at least 30 then 120 seconds. An unacknowledged attempt can be reclaimed after 90 seconds. Other non-2xx responses fail the job. A receiver should deduplicate by ID because a crash after acceptance can cause a repeat.

Webhook scope and event filters apply when work is queued. Each attempt reads the current URL and signing settings. Disabling or deleting the destination cancels pending work on its next attempt. An in-flight request can still arrive. Maintenance removes terminal records 14 days after creation.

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
    "auth_options": {"username": "pk-lf-..."},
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
    "auth_options": {"header_name": "x-api-key"},
    "credential_secret_id": "sec_LANGSMITH...",
    "sample_percent": 50.0
  }'
```

Store passwords, keys and bearer tokens in generic secrets. Use `secret_headers` to map other confidential header names to secret IDs. The `headers` map is visible to project readers. A missing credential prevents the request. The trace API and exporters share a projection of durable turn events, including token counts, event timing and tool names. All variants share these attributes.

Pass a [W3C Trace Context](https://www.w3.org/TR/trace-context/) `traceparent` header when creating an agent with an initial message or submitting an input. In the default `otel` variant, the resulting turn joins the caller's trace as a child of the supplied span. The original context survives scheduling and retries. Steering an existing turn leaves its context unchanged. Malformed or repeated headers are ignored. Without a valid caller, and for all other variants, the turn ID supplies the trace ID. A turn that waits for an approval or an answer is exported when the wait ends, so its trace includes the tool result. The rest of the work is a separate turn with its own trace. The exporter’s sampling percentage still controls delivery.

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

Every learning cycle enforces strict formal safety invariants: bounded recursion depth (`1..=5`), mandatory eval gating (`require_eval_gate: true`), zero permission weakening (no newly added tools, re-enabled disabled tools, weakened permission modes, new writable memory stores, or new MCP servers), automatic rollback on any regression or contract violation, and distilled lessons written to `/memory/<lesson_memory_store>/lessons/<cycle_id>/gen-<N>.md` unless they derive from untrusted content. For the full eval suite creation schema, assertion kinds, and learning-cycle lifecycle, see [Evals & Self-Recursive Learning](./evals-and-learning.md).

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

Attach `org`, `project`, `profile`, and per-`agent` USD budgets (`day` / `week` / `month` / `lifetime`) via `POST /api/v1/orgs/{orgID}/budgets` so a runaway PR loop or nightly audit stops cleanly with a `budget_reached` error instead of burning unbounded LLM spend. Agents that work in parallel can finish above the limit unless the budget sets [`reserve_estimated_cost`](./agents.md#cost-budgets).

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
