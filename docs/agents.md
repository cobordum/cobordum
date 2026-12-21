[Documentation Index](./README.md)

# Creating & Running Agents

In Cobordum, every agent is defined by an immutable, content-hashed **AgentConfig** (YAML or JSON v1). You can launch agents directly from YAML with `cobordum run`, manage versioned configs and reusable **AgentProfiles** via the HTTP API, stream real-time events over SSE, and enforce human-in-the-loop tool approvals, guardrails, budgets, and schedules.

## Table of Contents

- [Quickstart: Your First Agent](#quickstart-your-first-agent)
- [1. AgentConfig YAML v1 Schema](#1-agentconfig-yaml-v1-schema)
- [2. All 33 Built-in Tools](#2-all-33-built-in-tools)
- [3. The 9 Implicit Tool Injection Rules](#3-the-9-implicit-tool-injection-rules)
- [4. Permissions & Human-in-the-Loop Approvals](#4-permissions--human-in-the-loop-approvals)
- [5. Custom Tools, Deferred Tools & MCP Servers](#5-custom-tools-deferred-tools--mcp-servers)
- [6. Virtual Memory Stores & Skills](#6-virtual-memory-stores--skills)
- [7. Subagents & Concurrent Instances](#7-subagents--concurrent-instances)
- [8. Running & Managing Agents via HTTP API](#8-running--managing-agents-via-http-api)
- [9. Real-Time SSE Streaming](#9-real-time-sse-streaming)
- [10. Runtime Controls Around Agents](#10-runtime-controls-around-agents)

---

## Quickstart: Your First Agent

Save a minimal Agent YAML manifest (see [`examples/agent-assistant.yaml`](../examples/agent-assistant.yaml)):

```yaml
version: v1
instruction: "You are a concise engineering assistant. Call get_current_time for date questions."
model:
  provider_config: local-ollama
  name: inkling-2-mini:latest
tools:
  get_current_time:
    type: built_in
    enabled: true
    permission:
      mode: always_allow
```

Validate it offline, then run it locally in an ephemeral SQLite database:

```sh
cobordum validate examples/agent-assistant.yaml
cobordum run examples/agent-assistant.yaml \
  -m "What is the current UTC date and weekday?" \
  --ephemeral
```

---

## 1. AgentConfig YAML v1 Schema

AgentConfig parsing enforces strict schema validation (unknown fields are rejected at validation/compilation time):

```yaml
version: v1
instruction: >-
  You are a focused engineering agent. Inspect specs in /memory/workspace/,
  verify changes safely, and ask before running shell commands.
model:
  provider_config: local-ollama
  name: inkling-2-mini:latest
  context_window_tokens: 32768
  default_max_output_tokens: 1024
  cache_retention: short        # none | short | long
  reasoning:
    effort: medium
machine_sources:
  - machine_pool_name: dev-sandbox-pool
    cwd: /workspace
    description: Ephemeral build sandbox
    env_overlay:
      RUST_BACKTRACE: "1"
    secret_env_overlay:
      NPM_TOKEN: npm-token      # Org/project secret name (not sec_... ID); COBORDUM_* keys are forbidden
    max_machines: 2
    initial_num_machines: 1
    delete_after_idle_minutes: 30
    machine_cpu: 2
    machine_memory_mb: 4096
memory_stores:
  - name: workspace
    access: read_write          # read | read_write
skills:
  - rust-review
tools:
  get_current_time:
    type: built_in              # built_in (default) | custom
    enabled: true
    permission:
      mode: always_allow        # always_allow | always_ask | always_deny
      parameters: {}
  run_command:
    type: built_in
    enabled: true
    permission:
      mode: always_ask
  delete_machine:
    type: built_in
    enabled: false
    permission:
      mode: always_deny
  lookup_ticket:
    type: custom
    enabled: true
    description: Fetch an internal support ticket by ID.
    input_schema:
      type: object
      required: ["ticket_id"]
      properties:
        ticket_id:
          type: string
    timeout_seconds: 60
    deferred: false
    permission:
      mode: always_allow
mcp:
  linear:
    url: https://mcp.linear.app/mcp
    auth:
      type: bearer              # bearer | oauth | sigv4
      secret_id: sec_01j...
      # service: execute-api    # optional, for sigv4
      # region: us-east-1       # optional, for sigv4
    default_enabled: true
    deferred: true
    code_mode: false
    permission:
      mode: always_ask
    tools:
      list_issues:
        enabled: true
        permission:
          mode: always_allow
subagents:
  log_analyst:
    type: self                  # self | profile
    description: Inspects a single service's logs.
    instruction:
      append: "Return a concise 5-bullet root-cause summary."
    model:
      name: inkling-2-mini:latest
      default_max_output_tokens: 512
    max_instances: 4
    archive_after_idle_minutes: 15
  security_auditor:
    type: profile
    profile: security-auditor-profile
    max_instances: 2
max_subagents: 6                # Forbidden when subagents is empty
max_depth: 2                    # 1..=8 (default: 1)
agents:
  all_project_agents: false
  agent_ids: []
  agent_profile_ids: []
git_credentials:
  integration: github-prod
  repository_ids: [123456]
  read_only: true
code_mode:
  enabled: false
  default_allowed: false
interaction_handlers: {}
```

### Key Schema Validation Rules

- **`version`**: Optional; if provided, must be `"v1"`.
- **`instruction`** and **`model`** (`provider_config` + `name`): Required and non-empty.
- **`machine_sources`**: Each entry must specify **exactly one** of `machine_name` (BYO daemon machine) OR `machine_pool_name` (ephemeral sandbox pool). Pool sizing fields (`max_machines`, `initial_num_machines`, `delete_after_idle_minutes`, `machine_cpu`, `machine_memory_mb`) are **forbidden** on `machine_name` sources. On pool sources, `initial_num_machines` cannot exceed `max_machines`. Environment variable keys in `env_overlay` and `secret_env_overlay` cannot use the reserved `COBORDUM_` prefix.
- **`tools`**: Keys starting with `mcp__` are rejected here (configure MCP servers under `mcp:`). Custom tools (`type: custom`) require non-empty `description` and `input_schema`, and cannot use reserved names (`tool_search`, `call_deferred_tool`, or `int__*`). `tool_search` cannot be deferred and only supports `always_allow` permission.
- **`subagents`**: `type` must be `"self"` or `"profile"`. `type: profile` requires a non-empty `profile` field. `max_subagents` cannot be set when `subagents` is empty. `max_depth` must be in `1..=8` (defaults to `1`).

> **Important — What does NOT belong in Agent YAML:**
> `budgets`, `cron-triggers`, `event-webhooks`, `otel-exporters`, and `integrations` are **HTTP API resources**, and default guardrails are enforced by the platform runtime (see [System Architecture](./design/architecture.md)). Placing any of those keys in an Agent YAML file fails validation because unknown top-level keys are strictly rejected.

---

## 2. All 33 Built-in Tools

Cobordum ships 33 static built-in tools (queryable live at `GET /api/v1/tool-catalog`). Every tool defaults to `always_allow` permission unless overridden in `tools:`.

### Machine Execution & Process Control (6)

| Tool | Implicit? | Code Mode? | Capability | Description |
|---|---|---|---|---|
| `run_command` | Yes | No | `shell_exec` | Execute a shell command (`default`, `sh`, `bash`, `zsh`, `pwsh`, `powershell`, `cmd`; `pipe` or `pty`) on an attached machine. |
| `write_process` | Yes | No | `process_control` | Write input data to a running PTY process. |
| `read_process` | Yes | No | `process_control` | Read output bytes from a running or exited process. |
| `watch_process` | Yes | No | `process_control` | Watch process output matching a regex pattern. |
| `stop_process` | Yes | No | `process_control` | Interrupt (`interrupt`) or terminate (`terminate`) a running process. |
| `list_processes` | Yes | No | `process_control` | List processes started by this agent. |

### Machine Lifecycle (4)

| Tool | Implicit? | Code Mode? | Capability | Description |
|---|---|---|---|---|
| `create_machine` | Yes | No | `machine_lifecycle` | Provision a new sandbox machine from an attached pool. |
| `delete_machine` | Yes | No | `machine_lifecycle` | Delete a pool-provisioned machine. |
| `list_machines` | Yes | No | `machine_lifecycle` | List machines attached to this agent. |
| `inspect_machine` | Yes | No | `machine_lifecycle` | Inspect metadata and status of an attached machine. |

### Virtual Storage, Memory, Artifacts & Skills (7)

| Tool | Implicit? | Code Mode? | Capability | Description |
|---|---|---|---|---|
| `storage_list` | Yes | Yes | `memory_read` | List files in `/memory` or `/artifacts` matching a pattern. |
| `storage_read` | Yes | Yes | `memory_read` | Read lines or character ranges from `/memory` or `/artifacts`. |
| `storage_write` | Yes | No | `memory_write` | Write or append a file in a writable `/memory` store (`content` must be supplied; `script` edits are not supported). |
| `storage_search` | Yes | Yes | `memory_read` | Search `/memory` or `/artifacts` using regex patterns. |
| `storage_upload` | Yes | No | `file_transfer` | Upload a file from a machine into `/artifacts` or `/memory`. |
| `storage_download` | Yes | No | `file_transfer` | Download a file from `/artifacts` or `/memory` onto a machine. |
| `skill` | Yes | No | `memory_read` | Load a skill's `SKILL.md` instructions and sync supporting files. |

### Multi-Agent Subagents & Peers (5)

| Tool | Implicit? | Code Mode? | Capability | Description |
|---|---|---|---|---|
| `spawn_agent` | Yes | No | `subagent_control` | Spawn a subagent with a fresh context for a task. |
| `read_agent` | Yes | No | `subagent_control` | Read turns and events from a subagent or authorized peer (`wait_ms` up to `30000`). |
| `send_agent_message` | Yes | No | `subagent_control` | Send a message to an active subagent or authorized peer. |
| `stop_agent` | Yes | No | `subagent_control` | Cancel or archive a descendant subagent (ancestor-only). |
| `list_agents` | Yes | No | `subagent_control` | List subagents and peer agents visible to this agent (`all`, `subagent`, `peer`). |

### Web, Integrations, Scheduling, Time, Discovery & Human Interaction (11)

| Tool | Implicit? | Code Mode? | Capability | Description |
|---|---|---|---|---|
| `list_github_repositories` | Yes | No | `integration_read` | List GitHub repositories granted via `git_credentials`. |
| `tool_search` | Yes | No | `memory_read` | Search deferred tools by regular expression. |
| `ask_question` | No | No | `human_interaction` | Ask a human operator one or more structured questions. |
| `web_search` | No | Yes | `web_read` | Search the web for up-to-date information (`EXA_API_KEY` or configured adapter). |
| `web_fetch` | No | Yes | `web_read` | Fetch and extract readable content (`markdown` or `text`) from an HTTP/HTTPS URL (SSRF-protected). |
| `get_current_time` | No | No | `time_read` | Return current UTC timestamp, Unix seconds, and weekday. |
| `list_scheduled_messages` | No | No | `schedule_manage` | List this agent's self-scheduled messages and cron schedules. |
| `create_scheduled_message` | No | No | `schedule_manage` | Schedule a one-time (`timestamp`/`delay_seconds`) or recurring (`cron` + `timezone`) message for this agent. |
| `delete_scheduled_message` | No | No | `schedule_manage` | Delete a scheduled message or cron schedule by ID. |
| `list_interaction_handlers` | No | No | `human_interaction` | List eligible human interaction routing handlers. |
| `set_interaction_handler` | No | No | `human_interaction` | Set the active human interaction routing handler. |

---

## 3. The 9 Implicit Tool Injection Rules

When Cobordum compiles an AgentConfig, it automatically injects built-in tools (enabled with `always_allow`, unless you explicitly override or disable them in `tools:`) based on what your manifest attaches:

1. **Any `machine_sources` entry** (`machine_name` or `machine_pool_name`) injects the 10 machine tools: `run_command`, `write_process`, `read_process`, `stop_process`, `watch_process`, `list_processes`, `list_machines`, `inspect_machine`, `storage_upload`, `storage_download`.
2. **Any `machine_pool_name` source** additionally injects the 2 pool lifecycle tools: `create_machine`, `delete_machine`.
3. **Non-empty `skills`** injects `skill`.
4. **`git_credentials` present** injects `list_github_repositories`.
5. **Non-empty `subagents`** injects `spawn_agent` and `stop_agent`.
6. **Non-empty `subagents` OR `agents` with any peer target** (`all_project_agents: true`, non-empty `agent_ids`, or non-empty `agent_profile_ids`) injects `list_agents`, `read_agent`, and `send_agent_message`.
7. **Any `memory_stores` entry with `access: read_write`** injects `storage_write`.
8. **Any enabled deferred tool** (in `tools:` or `mcp:`) injects `tool_search` (and fails validation if `tool_search` is explicitly disabled).
9. **Any other implicit tool, any `mcp` server, any `memory_stores` entry, OR any explicitly enabled tool** injects the 3 read-only storage tools: `storage_list`, `storage_read`, `storage_search`.

You can preview the exact effective tool map for any YAML before creating a config:

```sh
cobordum validate examples/agent-multi-instance-triage.yaml --json
# Or via HTTP API:
# POST /api/v1/orgs/{orgID}/projects/{projectID}/agent-configs/tools
```

---

## 4. Permissions & Human-in-the-Loop Approvals

Every tool entry (built-in, custom, or MCP) supports one of 3 permission modes, evaluated uniformly for both `model` and `program` callers:

| Mode | Behavior |
|---|---|
| `always_allow` | Tool call transitions immediately to `ready` and executes without human approval. |
| `always_ask` | Tool call pauses in `awaiting_permission` and opens an `AgentInteraction` (`kind: permission`). |
| `always_deny` | Tool call is immediately rejected (`completed` with `denied` outcome). |

`permission.parameters` must be an empty JSON object `{}` (omitting it defaults to `{}`).

### Resolving Pending Approvals via HTTP API

When an agent invokes an `always_ask` tool (for example `run_command` in [`examples/agent-factory-worker.yaml`](../examples/agent-factory-worker.yaml)), its turn pauses and returns `paused_on_interaction`.

1. **List pending interactions** for a project or a specific agent:

```sh
curl -sS "$COBORDUM_URL/api/v1/orgs/$COBORDUM_ORG/projects/$COBORDUM_PROJECT/interactions" \
  -H "Authorization: Bearer $COBORDUM_TOKEN" | jq .
```

2. **Approve or deny the interaction**: Standard permission forms have 2 options — index `0` = **Allow**, index `1` = **Deny** (which allows optional explanatory `text`):

```sh
# Approve (option index 0)
curl -sS -X POST \
  "$COBORDUM_URL/api/v1/orgs/$COBORDUM_ORG/projects/$COBORDUM_PROJECT/agents/$AGENT_ID/interactions/$INTERACTION_ID/resolve" \
  -H "Authorization: Bearer $COBORDUM_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"answers":[{"option_indices":[0]}]}' | jq .

# Deny with reason (option index 1)
curl -sS -X POST \
  "$COBORDUM_URL/api/v1/orgs/$COBORDUM_ORG/projects/$COBORDUM_PROJECT/agents/$AGENT_ID/interactions/$INTERACTION_ID/resolve" \
  -H "Authorization: Bearer $COBORDUM_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"answers":[{"option_indices":[1],"text":"Do not run migrations during freeze window."}]}' | jq .
```

The same resolution endpoint answers structured `ask_question` interactions (one `InteractionAnswer` per question in positional order).

---

## 5. Custom Tools, Deferred Tools & MCP Servers

### Custom Tools

When an agent calls an `always_allow` `type: custom` tool, the turn pauses (`paused_on_custom_tool`) with the tool call in **`ready`** state (note: only `ask_question` pauses in `waiting` state) until your application submits the result:

```sh
curl -sS -X POST \
  "$COBORDUM_URL/api/v1/orgs/$COBORDUM_ORG/projects/$COBORDUM_PROJECT/agents/$AGENT_ID/tool-calls/$TOOL_CALL_ID/result" \
  -H "Authorization: Bearer $COBORDUM_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "outcome": "succeeded",
    "content_blocks": [
      {"type": "text", "text": "Ticket #4219 is open (priority P1, assigned to platform-oncall)."}
    ]
  }' | jq .
```

Valid `outcome` values are `succeeded`, `failed`, `denied`, and `canceled`.

### Deferred Tools & `tool_search`

Mark large toolsets or MCP servers with `deferred: true` to keep the initial model prompt lean. Cobordum automatically injects `tool_search` so the model discovers deferred tools on demand by regex.

### MCP Servers

Attach remote Streamable HTTP MCP servers under `mcp:`. Authentication accepts `bearer`, `oauth` (via `POST /api/v1/orgs/{orgID}/secrets/mcp-oauth`), or `sigv4` (with `service` and `region`), always referencing an encrypted `secret_id`. Note: for `auth.type: sigv4`, the schema fields (`service`, `region`) are validated and stored, while runtime currently sends Bearer/raw token headers without native AWS SigV4 request signing. You can preview tools exposed by an MCP server before saving a config:

```sh
curl -sS -X POST \
  "$COBORDUM_URL/api/v1/orgs/$COBORDUM_ORG/projects/$COBORDUM_PROJECT/mcp-servers/tools" \
  -H "Authorization: Bearer $COBORDUM_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"url": "https://mcp.example.com/mcp", "auth_secret_id": "sec_01j..."}' | jq .
```

---

## 6. Virtual Memory Stores & Skills

### Virtual Memory Stores

Memory stores give agents durable, project-scoped virtual filesystems mounted at `/memory/<store-name>/` (with per-agent `read` or `read_write` access).

```sh
# 1. Create a memory store
STORE_ID=$(curl -sS -X POST \
  "$COBORDUM_URL/api/v1/orgs/$COBORDUM_ORG/projects/$COBORDUM_PROJECT/memory-stores" \
  -H "Authorization: Bearer $COBORDUM_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"factory-workspace","description":"Shared specs and plans","agent_access":"read_write"}' \
  | jq -r '.memory_store.id')

# 2. Create a new file (OMIT expected_digest when creating a new file)
WRITE_RESP=$(curl -sS -X PUT \
  "$COBORDUM_URL/api/v1/orgs/$COBORDUM_ORG/projects/$COBORDUM_PROJECT/memory-stores/$STORE_ID/file?path=spec.md" \
  -H "Authorization: Bearer $COBORDUM_TOKEN" \
  --data-binary '# Feature Spec')
DIGEST=$(echo "$WRITE_RESP" | jq -r '.digest') # e.g. sha256:<hex>

# 3. Overwrite an existing file (MUST pass ?expected_digest=sha256:<hex> or HTTP 409 Conflict is returned)
curl -sS -X PUT \
  "$COBORDUM_URL/api/v1/orgs/$COBORDUM_ORG/projects/$COBORDUM_PROJECT/memory-stores/$STORE_ID/file?path=spec.md&expected_digest=$DIGEST" \
  -H "Authorization: Bearer $COBORDUM_TOKEN" \
  --data-binary '# Feature Spec v2' | jq .

# 4. List files (DELETE .../file?path=...&expected_digest=sha256:<hex> also requires expected_digest)
curl -sS "$COBORDUM_URL/api/v1/orgs/$COBORDUM_ORG/projects/$COBORDUM_PROJECT/memory-stores/$STORE_ID/files" \
  -H "Authorization: Bearer $COBORDUM_TOKEN" | jq .
```

### Skills (`SKILL.md`)

Create reusable instruction packages with YAML frontmatter via `POST /api/v1/orgs/{orgID}/skills` (`skill_md`, `owner_kind`: `org|project|user`, optional `owner_project_id`), optionally grant org skills to projects (`POST /api/v1/orgs/{orgID}/skills/{skillID}/grants`), and list them under `skills:` in your Agent YAML.

---

## 7. Subagents & Concurrent Instances

An agent can spawn parallel worker instances using `subagents`, `max_subagents`, and `max_depth`. See [`examples/agent-multi-instance-triage.yaml`](../examples/agent-multi-instance-triage.yaml) for a complete runnable example (`log_analyst` with `max_instances: 4`, `remediation_drafter` with `max_instances: 2`, `max_subagents: 6`, `max_depth: 2`).

When Cobordum derives a child subagent config, it enforces strict privilege reduction:

- **Stripped from every child**: `agents` (peer lists), `interaction_handlers`, `git_credentials`, `list_github_repositories`, `list_interaction_handlers`, `set_interaction_handler`, and all `int__*` integration tools.
- **Depth cap enforcement**: Once a child reaches `max_depth`, `subagents`, `max_subagents`, and all 5 inter-agent tools (`spawn_agent`, `stop_agent`, `list_agents`, `read_agent`, `send_agent_message`) are stripped.
- **Overrides applied**: `instruction.append` is appended to the parent instruction, and any fields set under `subagents.<key>.model` override the parent model config.

---

## 8. Running & Managing Agents via HTTP API

### Create a Config, Launch an Agent, and Send Follow-up Inputs

```sh
# 1. Compile and store an AgentConfig
CFG_ID=$(curl -sS -X POST \
  "$COBORDUM_URL/api/v1/orgs/$COBORDUM_ORG/projects/$COBORDUM_PROJECT/agent-configs" \
  -H "Authorization: Bearer $COBORDUM_TOKEN" \
  -H "Content-Type: application/json" \
  -d "$(jq -Rs '{source: ., source_format: "yaml"}' examples/agent-assistant.yaml)" \
  | jq -r '.id')

# 2. Launch an agent (set sync: true to block until the initial turn finishes, or false for async + SSE)
LAUNCH=$(curl -sS -X POST \
  "$COBORDUM_URL/api/v1/orgs/$COBORDUM_ORG/projects/$COBORDUM_PROJECT/agents" \
  -H "Authorization: Bearer $COBORDUM_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "config": "'"$CFG_ID"'",
    "name": "assistant-01",
    "message": "What is the current UTC date?",
    "sync": true
  }')
AGENT_ID=$(echo "$LAUNCH" | jq -r '.agent.id')
echo "$LAUNCH" | jq -r '.turn_summary.final_response'

# 3. Send a follow-up message (delivery_mode: queued | steering | immediate)
curl -sS -X POST \
  "$COBORDUM_URL/api/v1/orgs/$COBORDUM_ORG/projects/$COBORDUM_PROJECT/agents/$AGENT_ID/inputs" \
  -H "Authorization: Bearer $COBORDUM_TOKEN" \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: followup-001" \
  -d '{
    "message": "Now format that date as ISO-8601 week notation.",
    "delivery_mode": "queued",
    "sync": true
  }' | jq -r '.turn_summary.final_response'
```

### Create an Agent Profile (`aprf_...`)

Bind a versioned `AgentConfig` to a named **AgentProfile** so you can reference it from `subagents` (`type: profile`), cron triggers, integrations, or safe compare-and-swap config promotions:

```sh
PROFILE_ID=$(curl -sS -X POST \
  "$COBORDUM_URL/api/v1/orgs/$COBORDUM_ORG/projects/$COBORDUM_PROJECT/agent-profiles" \
  -H "Authorization: Bearer $COBORDUM_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "engineering-assistant",
    "description": "Default engineering assistant profile",
    "config": "'"$CFG_ID"'"
  }' | jq -r '.agent_profile.id')
# Returns an AgentProfile ID with prefix aprf_...
```

### Live Config Updates, Cancel & Archive

- **Hot-swap config on a live agent**: `POST .../agents/{agentID}/config` (`source`, `source_format`, optional `expected_current_config_id` CAS check).
- **Cancel in-flight turn**: `POST .../agents/{agentID}/cancel`.
- **Archive an agent**: `POST .../agents/{agentID}/archive`.

---

## 9. Real-Time SSE Streaming

Subscribe to durable + live events for an agent (and, when streaming a root agent, all of its descendant subagents):

```sh
curl -N -H "Authorization: Bearer $COBORDUM_TOKEN" \
  "$COBORDUM_URL/api/v1/orgs/$COBORDUM_ORG/projects/$COBORDUM_PROJECT/agents/$AGENT_ID/events/stream?stream_deltas=true&after_sequence=0"
```

- **Replay & resume**: Pass `?after_sequence=<seq>` or the standard `Last-Event-ID: <seq>` header. Cobordum subscribes to the live event bus *before* reading durable replay pages so zero events are dropped across the boundary.
- **Named SSE event frames (7 total)**: `agent_input`, `model_output`, `tool_result`, `context_checkpoint`, `tool_call_update`, `model_output_delta` (when `stream_deltas=true`), and `error`, plus `:heartbeat` keep-alives every 10 seconds.

---

## 10. Runtime Controls Around Agents

### Built-In Runtime Guardrails

Every agent turn automatically runs through Cobordum's built-in runtime guardrail policy (see [System Architecture](./design/architecture.md) and [Security & Dual-Sandbox Design](./design/security-and-dual-sandbox.md)):

| Category | Default Action | Coverage |
|---|---|---|
| Prompt Injection | `taint_untrusted` | Detects instruction-override / exfiltration phrases and raises taint level. |
| Secret Exfiltration | `redact` | Redacts PEM private keys, `cobordum_*` tokens, AWS `AKIA*`, GitHub PATs, OpenAI `sk-*`, Anthropic `sk-ant-*` (`[REDACTED_SECRET]`). |
| PII Protection | `redact` | Redacts US SSNs and credit card numbers (`[REDACTED_PII]`). |
| Dangerous Commands | `require_approval` | Flags `rm -rf /`, fork bombs, `curl|sh`, `dd of=/dev/...`, cloud IMDS `169.254.169.254`, `/etc/shadow`. |
| Loop Breakers | `block` | Hard cap of `64` tool calls per turn and `8` consecutive failed tool calls. |

### Cost Budgets

Enforce USD spending caps evaluated broadest-scope-first (`org` > `project` > `profile` > `agent`) over `day`, `week`, `month`, or `lifetime` intervals:

```sh
curl -sS -X POST "$COBORDUM_URL/api/v1/orgs/$COBORDUM_ORG/budgets" \
  -H "Authorization: Bearer $COBORDUM_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "scope": "project",
    "project_id": "'"$COBORDUM_PROJECT"'",
    "interval": "day",
    "amount_usd": "25.00"
  }' | jq .
```

### Cron Triggers

Schedule recurring 5-field cron jobs targeting an existing `agent`, a `profile` (spawning a fresh agent per fire), or a connected `integration`. Templates support `{{.trigger.name}}`, `{{.trigger.fired_at}}`, `{{.trigger.last_fired_at}}`, and `{{.trigger.local_date}}`:

```sh
curl -sS -X POST \
  "$COBORDUM_URL/api/v1/orgs/$COBORDUM_ORG/projects/$COBORDUM_PROJECT/cron-triggers" \
  -H "Authorization: Bearer $COBORDUM_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "nightly-triage",
    "schedule": "0 2 * * *",
    "timezone": "UTC",
    "message_template": "Run nightly triage for {{.trigger.local_date}} ({{.trigger.name}}).",
    "target": {
      "type": "agent",
      "agent_id": "'"$AGENT_ID"'",
      "delivery_mode": "queued"
    }
  }' | jq .
```

Trigger a cron job on demand with `POST .../cron-triggers/{cronTriggerID}/run`.

### Event Webhooks & OTel Exporters

- **Event Webhooks** (`POST .../event-webhooks`): Subscribe to any of the 5 event types (`agent_input`, `model_output`, `tool_result`, `context_checkpoint`, `tool_call_update`) scoped to `project`, `profile`, or `agent`, with optional HMAC signing via `signing_secret_id`.
- **OpenTelemetry Exporters** (`POST .../otel-exporters`): Stream traces to `otel`, `langfuse`, `braintrust`, or `langsmith` backends (`protobuf` or `json` encoding; `braintrust` and `langsmith` require `protobuf`).

---

## Related Guides & Examples

- [`examples/agent-assistant.yaml`](../examples/agent-assistant.yaml) — Minimal assistant with `get_current_time`.
- [`examples/agent-multi-instance-triage.yaml`](../examples/agent-multi-instance-triage.yaml) — Parallel subagent pools (`max_instances`, `max_subagents`, `max_depth`) + permission gates.
- [`examples/agent-factory-worker.yaml`](../examples/agent-factory-worker.yaml) — Reusable worker manifest with shared memory and `always_ask` shell gate.
- [Multi-Agent Swarms](./swarms.md) — Compose multiple agents into DAGs and peer meshes.
- [Evals & Self-Recursive Learning](./evals-and-learning.md) — Test and iteratively refine agent configs.
- [CLI & API Reference](./cli-and-api-reference.md) — Full CLI and HTTP API reference.
