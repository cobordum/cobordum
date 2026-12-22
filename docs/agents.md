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

In a new workspace, `local-ollama` and `ollama` both select the built-in Ollama endpoint. After registering either name, use the exact provider name and capitalization. Deleting that registration keeps the aliases reserved. Register the provider again to use it.

Once a provider has a configured model, each project needs a grant for the model it uses. With MCP, pass grant overrides inside `settings` on `grant_models_add`. Use `grant_models_edit` to change them. A provider retry stops if the agent configuration or model policy changed during the wait. Send the next message after reviewing the change.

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
  context_window_tokens: 32768  # Also sent to Ollama as num_ctx.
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
      NPM_TOKEN: npm-token      # Generic secret name. Process output will be withheld.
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
      type: bearer              # bearer | oauth
      secret_id: sec_01j...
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
- Each **`machine_sources`** entry selects one unique BYO `machine_name` or `machine_pool_name`. Only pool sources accept sizing and idle settings. `max_machines` and `initial_num_machines` default to one. A zero maximum also disables initial allocation. The initial count cannot exceed the maximum. See [pool launch and cleanup](./multi-installation.md#attaching-machines--pools-in-agent-yaml-machine_sources).
- **`env_overlay`** supplies plain variables. Pool providers also receive them at startup. **`secret_env_overlay`** names project-accessible generic secrets for daemon processes. The control plane withholds stdout and stderr when these processes use a secret. A null entry removes an inherited variable from the corresponding map. Keep each name in only one effective map. The daemon reserves `PATH`, `COBORDUM_*` and process-loader variables.
- **`tools`**: Keys starting with `mcp__` are rejected here (configure MCP servers under `mcp:`). Custom tools (`type: custom`) require non-empty `description` and `input_schema`, and cannot use reserved names (`tool_search`, `call_deferred_tool`, or `int__*`). `tool_search` cannot be deferred and only supports `always_allow` permission.
- **`subagents`**: `type` must be `"self"` or `"profile"`. `type: profile` requires a non-empty `profile` field. `max_subagents` cannot be set when `subagents` is empty. `max_depth` must be in `1..=8` (defaults to `1`).
- `archive_after_idle_minutes` on a subagent applies only to a quiet subtree. Maintenance defers archival while a member is recently active, running, awaiting input, holding a live lease or process, or has queued or scheduled work. An enabled cron targeting a member also keeps the subtree active. Explicit archive still cancels work.

> **Important — What does NOT belong in Agent YAML:**
> `budgets`, `cron-triggers`, `event-webhooks`, `otel-exporters`, and `integrations` are **HTTP API resources**, and default guardrails are enforced by the platform runtime (see [System Architecture](./design/architecture.md)). Placing any of those keys in an Agent YAML file fails validation because unknown top-level keys are strictly rejected.

---

## 2. All 33 Built-in Tools

Cobordum ships 33 static built-in tools (queryable live at `GET /api/v1/tool-catalog`). Every tool defaults to `always_allow` permission unless overridden in `tools:`.

### Machine Execution & Process Control (6)

| Tool | Implicit? | Code Mode? | Capability | Description |
|---|---|---|---|---|
| `run_command` | Yes | No | `shell_exec` | Run a command with pipe I/O. Specify `machine_id` for multiple online targets or dual sandbox grants. |
| `write_process` | Yes | No | `process_control` | Write UTF-8 data to the standard input of a running daemon process. |
| `read_process` | Yes | No | `process_control` | Read buffered output from a UTF-8 byte offset and return the next offset. |
| `watch_process` | Yes | No | `process_control` | Wait for output or a matching regex, completion or a timeout. |
| `stop_process` | Yes | No | `process_control` | Request `interrupt` (Unix) or `terminate`. Check the process state for the final outcome. |
| `list_processes` | Yes | No | `process_control` | List processes started by this agent. |

A configured target always requires its daemon. Host execution is available only for untargeted commands without machine sources and with local execution explicitly enabled. See [command dispatch and outcomes](./design/architecture.md#command-execution-and-process-outcomes).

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
| `storage_search` | Yes | Yes | `memory_read` | Search `/memory`, a store, a directory or file in it, or `/artifacts` using regex patterns. |
| `storage_upload` | Yes | No | `file_transfer` | Unavailable. The daemon has no machine file-upload action. |
| `storage_download` | Yes | No | `file_transfer` | Unavailable. The daemon has no machine file-download action. |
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
| `delete_scheduled_message` | No | No | `schedule_manage` | Cancel a pending reminder or recurring schedule this agent created. |
| `list_interaction_handlers` | No | No | `human_interaction` | List eligible human interaction routing handlers. |
| `set_interaction_handler` | No | No | `human_interaction` | Set the active human interaction routing handler. |

---

### Reminder ownership and timing

Use exactly one of `timestamp` (RFC 3339), `delay_seconds` or `cron`. One-time reminders must be in the future and within 365 days. The optional IANA `timezone` applies only to cron expressions and defaults to UTC. The agent can hold up to 32 recurring reminders. Its one-time reminders share the 25 scheduled input slots.

The listing and deletion tools use server-recorded ownership. Operator-created work, schedules from earlier versions without an ownership marker, and messages already released to the queue are managed through the project API. A recurring reminder preserves the trust level of its creator through subsequent edits and firings.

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
| `always_allow` | The permission setting itself requires no approval. Guardrails and untrusted input can still require approval or block the call. |
| `always_ask` | An otherwise eligible call needs approval before execution. The `ask_question` tool opens its own question form. |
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

The same resolution endpoint answers structured `ask_question` interactions (one `InteractionAnswer` per question in positional order). For a blueprint gate with `destination.open_factory_run_id`, use [Open Factory resume](./open-factory-spec.md) instead.

The request returns after an approved platform tool finishes. Once accepted, the answer takes effect even if the client disconnects, and the tool keeps running in the API process. Sending the same answer again returns the saved resolution without running the tool twice. A graceful shutdown allows up to 20 seconds for approved tools to finish. If the process stops first, maintenance reports the call as interrupted after 30 minutes, or after the time that a `watch_process` call asked for if that is longer.

The project lists contain open interactions and unfinished calls across active agents. Use the agent lists to inspect history, with `include_subagents=true` to include descendants at every depth. Read the rows in `data` and pass `next_cursor` back as `cursor` with the same filters until it is null.

---

## 5. Custom Tools, Deferred Tools & MCP Servers

### Custom Tools

A custom call becomes **`ready`** only after all required approvals. An `always_ask` custom tool needs approval. An untrusted context also requires approval for a custom tool in either sandbox mode, even with `always_allow`. An `always_deny` call never becomes ready. Once the call is ready, the turn stays paused until your application submits the result or the call times out.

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

Use `GET …/tool-calls?type=custom&state=ready` to poll the project queue. Add one `names` parameter per tool to restrict the queue. Route each result to the returned `agent_id` and tool call `id`. **If `input_redacted` is true, do not execute the changed arguments.** Report a failed result so the agent can request safe input.

Submit `succeeded` or `failed` with up to 1 MiB of text and structured data combined. The runtime can also record `denied` and `canceled`. Media submissions return HTTP 415. A successful submission returns HTTP 201 with `tool_call` and the committed `tool_result`. A repeat submission returns HTTP 409 with `tool_call_already_completed`.

### Deferred Tools & `tool_search`

Mark large toolsets or MCP servers with `deferred: true` to keep the initial model prompt lean. Cobordum automatically injects `tool_search` so the model discovers deferred tools on demand by regex.

### MCP Servers

Configure Streamable HTTP servers under `mcp`. A server key starts with a letter, may contain letters, digits and hyphens, and has a 32-character limit. Per-tool override names can also contain underscores and have a 64-character limit. For example, `mcp__linear__get_issue` selects `get_issue` on `linear`. The default permission is `always_ask`.

Leave out `auth` for public endpoints. For `bearer`, use a generic secret containing the token in `value`. For `oauth`, use an `oauth_token_set` secret with a valid `access_token`. If the token declares `mcp_url` or `resource`, each must match the endpoint. The client rejects unsupported authentication modes, including SigV4, before sending credentials.

Use a project-owned secret or an organization secret explicitly granted to the project. Existing configurations may use an unambiguous secret name. Prefer a secret ID to keep the reference stable across renames. To obtain an OAuth token for a project, start the public-client PKCE flow with `POST /api/v1/orgs/{orgID}/secrets/mcp-oauth` and provide `owner: {"kind":"project","project_id":"proj_..."}`, `mcp_url` and `name`. Open the returned `authorization_url` as the initiating user. Omitting `owner` creates a private user secret. A callback can exchange its code once. If an exchange fails or the token expires, start a new flow. Automatic refresh is unavailable.

Preview an inventory before saving a configuration. Using a stored credential requires project management permission.

```sh
curl -sS -X POST \
  "$COBORDUM_URL/api/v1/orgs/$COBORDUM_ORG/projects/$COBORDUM_PROJECT/mcp-servers/tools" \
  -H "Authorization: Bearer $COBORDUM_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"url":"https://mcp.example.com/mcp","auth":{"type":"bearer","secret_id":"sec_..."}}' | jq .
```

Discovery and tool calls each share a 30-second deadline and a 5 MiB response budget across protocol fallback and pagination. Discovery rejects repeated cursors, duplicate tools and incomplete listings after 50 pages. The client checks JSON-RPC response IDs and accepts a matching SSE reply without waiting for the server to close the stream. Canceling a turn stops waiting for local requests. A server may already have applied a submitted operation.

### Web access

`web_fetch` accepts `markdown` or `text`, defaults to 30 seconds, and accepts a timeout of 1–120 seconds. Up to five redirects share that deadline. The client checks the installation's network rules and the agent's allowed and blocked domains before each request. Responses are limited to 5 MiB and extracted content to 100,000 characters.

`web_search` requires `EXA_API_KEY` with the bundled adapter. It accepts 1–20 results and optional recency windows of `day`, `week`, `month` or `year`. The runtime filters result URLs against the same domain rules before adding hits to model history. This filter does not restrict queries sent to the configured search service.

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

A package contains a UTF-8 `SKILL.md` with YAML frontmatter and optional supporting files. Put the files at the archive root or inside a single top-level directory. The frontmatter `name` identifies the skill for its owner. Uploading the same name again for that owner adds a revision.

```markdown
---
name: build-helper
description: Guide a release build.
---
Check the build output using scripts/check.sh.
```

With `SKILL.md` and `scripts/` in a local `build-helper/` directory, create an organization skill and then edit its instructions.

```sh
SKILLS="$COBORDUM_URL/api/v1/orgs/$COBORDUM_ORG/skills"
tar -czf build-helper.tar.gz -C build-helper SKILL.md scripts
SKILL_ID=$(curl -fsS "$SKILLS" \
  -H "Authorization: Bearer $COBORDUM_TOKEN" \
  -F 'owner={"kind":"org"};type=application/json' \
  -F 'archive=@build-helper.tar.gz;type=application/gzip' | jq -r '.id')

# After editing SKILL.md, keep every other file in the latest revision.
curl -fsS "$SKILLS/$SKILL_ID" \
  -H "Authorization: Bearer $COBORDUM_TOKEN" \
  -F 'skill_md=<build-helper/SKILL.md' | jq '{revision, revision_id, files}'
```

Send exactly one of `skill_md` or `archive` when updating by ID. An archive replaces the entire package. Updates must keep the original name and owner. To create a project skill, use `{"kind":"project","project_id":"..."}` as the owner. For a personal skill, use `{"kind":"user"}`. Earlier JSON clients can send `skill_md` and, on creation, `owner_kind` and `owner_project_id`.

The compressed archive limit is 25 MiB. A package may contain up to 1,000 regular files and directories, with up to 100 MiB of file contents in total and 256 KiB for `SKILL.md`. Use unique relative UTF-8 paths of at most 4,096 bytes. A single-skill GET returns `skill_md` and each file’s relative path and byte length.

Grant organization skills to projects with `POST /api/v1/orgs/{orgID}/skills/{skillID}/grants`. Reference an available skill by name under `skills:` in your agent YAML.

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
- **Cancel in-flight turn**: `POST .../agents/{agentID}/cancel`. This also stops a waiting web, MCP, `read_agent`, `read_process` or `watch_process` call and terminates the turn's running `run_command`. Calls that run after an approval or in Zone B notice within about a second. A submitted external operation may already have taken effect.
- **Archive an agent**: `POST .../agents/{agentID}/archive`.

---

## 9. Real-Time SSE Streaming

Subscribe to durable + live events for an agent (and, when streaming a root agent, all of its descendant subagents):

```sh
curl -N -H "Authorization: Bearer $COBORDUM_TOKEN" \
  "$COBORDUM_URL/api/v1/orgs/$COBORDUM_ORG/projects/$COBORDUM_PROJECT/agents/$AGENT_ID/events/stream?stream_deltas=true&after_sequence=0"
```

- **Replay and resume** with `?after_sequence=<id>` or the `Last-Event-ID: <id>` header. Save the last durable SSE `id` for each stream. A root stream numbers all events from the root and its descendants together. A direct subagent stream uses its own sequence. A durable event's JSON `sequence` is local to the agent that emitted it.
- **Named SSE event frames (7 total)**: `agent_input`, `model_output`, `tool_result`, `context_checkpoint`, `tool_call_update`, `model_output_delta` (when `stream_deltas=true`), and `error`, plus `:heartbeat` keep-alives every 10 seconds.
- **Access changes**: the server rechecks the caller every 10 seconds and closes the stream when the credential or project access is gone.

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

### Failed Turns

An agent whose turn fails returns to `idle`. Its `last_turn_failure` then has the `turn_sequence`, a `code` such as `upstream_unavailable` or `budget_reached`, a `message` and `failed_at`. A canceled turn does not set it, and the next turn clears it. Check it when `activity_state` returns to `idle` without a new model output.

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
    "amount_usd": "25.00",
    "reserve_estimated_cost": true
  }' | jq .
```

By default, a budget compares only recorded spend with its limit, so calls that overlap can finish above it. With `reserve_estimated_cost`, each call first holds the most it is expected to cost, and is refused with `budget_reached` if that does not fit next to the recorded spend and the other calls in progress. The real cost then replaces the reservation. Change the setting of an existing budget with `PATCH`.

- Calls need an output limit: `max_output_tokens` on the model or its grant, or `default_max_output_tokens` on the agent. Without one they fail with `validation_failed`.
- The whole output limit is reserved. Calls near the budget limit are refused earlier, and a lower output limit lets more calls run at once.
- Input tokens are estimated from the size of the request. A call that uses more than estimated can still pass the limit by the difference.
- A call that ends without reported usage returns its reservation. If the process stops during a call, the reservation expires one minute after the call's longest possible duration.
- Upgrade every worker before turning this on. Older versions do not reserve.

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
