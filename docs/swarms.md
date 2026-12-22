[Documentation Index](./README.md)

# Multi-Agent Swarms

Cobordum **Swarms** orchestrate multiple specialized agents from a single declarative YAML (or JSON) manifest with deterministic dependency graphs (`depends_on`), scoped peer collaboration (`peers` / `all_peers`), shared virtual memory stores, hard resource/timeout limits, monotonic taint propagation, and optional `dual_sandbox` isolation.

Use **subagents** inside a single Agent YAML when one lead agent dynamically fans out identical workers at runtime; use a **Swarm manifest** when you want an explicit, auditable multi-role pipeline (for example, `researcher -> reviewer -> coordinator` or a 5-stage Software Factory).

---

## 1. Quickstart: Validate & Run a Swarm

Validate [`examples/swarm-research-review.yaml`](../examples/swarm-research-review.yaml) offline to verify its DAG, entrypoint, peer wiring, and per-agent effective tools:

```sh
cobordum swarm validate examples/swarm-research-review.yaml
```

Run it locally in an ephemeral SQLite database against Ollama:

```sh
cobordum swarm run examples/swarm-research-review.yaml \
  -m "Focus especially on how ExecutionGrants prevent secret exfiltration." \
  --ephemeral
```

Emit structured JSON (`SwarmRunReport`) for scripts or CI pipelines:

```sh
cobordum swarm run examples/swarm-research-review.yaml --ephemeral --json
```

---

## 2. SwarmManifest YAML v1 Schema

Swarm manifests enforce strict schema validation (unknown fields are rejected at parse time):

```yaml
version: v1
name: research-and-review-swarm
description: Multi-agent coordinator, researcher, and reviewer swarm sharing virtual memory.
sandbox_mode: dual_sandbox          # direct | dual_sandbox (optional)

providers:
  local-ollama:
    api_format: ollama-native       # ollama-native | openai-chat-completions | openai-responses | anthropic-messages
    base_url: http://127.0.0.1:11434
    auth_kind: none                 # none | bearer | api_key
    # api_key_env: OPENAI_API_KEY   # forbidden when auth_kind is "none"; never COBORDUM_*

memory_stores:
  - name: shared-research
    description: Shared workspace for research briefs and review notes.

entrypoint: coordinator             # Required if the DAG has multiple terminal sinks

limits:
  max_total_agents: 8               # 1..=64 (default: 16)
  max_depth: 2                      # 1..=8  (default: 2)
  max_messages_per_agent: 32        # 1..=256 (default: 64)
  timeout_seconds: 180              # 1..=3600 (default: 300)

agents:
  researcher:
    role: researcher
    initial_message: "Draft a brief in /memory/shared-research/brief.md."
    config:                         # XOR with config_file
      version: v1
      instruction: "Write structured research notes to /memory/shared-research/brief.md."
      model:
        provider_config: local-ollama
        name: inkling-2-mini:latest
      memory_stores:
        - name: shared-research
          access: read_write

  reviewer:
    role: reviewer
    depends_on: [researcher]
    peers: [researcher]
    sandbox_mode: dual_sandbox      # optional per-agent override (upgrade-only)
    initial_message: "Review /memory/shared-research/brief.md."
    config:
      version: v1
      instruction: "Audit /memory/shared-research/brief.md for accuracy and safety."
      model:
        provider_config: local-ollama
        name: inkling-2-mini:latest
      memory_stores:
        - name: shared-research
          access: read

  coordinator:
    role: coordinator
    depends_on: [researcher, reviewer]
    all_peers: true                 # wires all sibling swarm agents ONLY (never other project agents)
    initial_message: "Produce the final executive summary."
    config:
      version: v1
      instruction: "Synthesize researcher and reviewer outputs into a final summary."
      model:
        provider_config: local-ollama
        name: inkling-2-mini:latest
      memory_stores:
        - name: shared-research
          access: read
```

### Schema & Provider Rules

- **`version`**: Optional; if present, must be `"v1"`.
- **`name`**: Required, non-empty.
- **`providers`**:
  - Provider keys keep their exact spelling. Use 1–64 characters with no control characters or surrounding whitespace.
  - `api_format`: `ollama-native`, `openai-chat-completions`, `openai-responses`, or `anthropic-messages`.
  - `base_url` requires `http://` or `https://` and a valid host. Omit user information, the query string and the fragment. The endpoint must pass `SsrfPolicy`.
  - `auth_kind`: `none` (default), `bearer`, or `api_key`. (When creating org providers, `bearer` maps to `bearer_token` and `api_key` maps to `api_key_header`.)
  - `api_key_env`: Forbidden when `auth_kind: none`; cannot contain whitespace or use the reserved `COBORDUM_` prefix.
  - Local `cobordum swarm run` reads `api_key_env` from the process environment. For a new provider, the encrypted organization secret and provider configuration commit together. Existing providers keep their saved settings. For remote runs, register authenticated providers through `POST /api/v1/orgs/{orgID}/model-provider-configs` first. The server does not read host environment variables named in a manifest.

Example `providers:` block for OpenAI and Anthropic in local CLI mode (export `OPENAI_API_KEY` and `ANTHROPIC_API_KEY` before running `cobordum swarm run`; in remote mode, pre-register these providers in the org instead):

```yaml
providers:
  openai-prod:
    api_format: openai-chat-completions
    base_url: https://api.openai.com/v1
    auth_kind: bearer
    api_key_env: OPENAI_API_KEY
  anthropic-prod:
    api_format: anthropic-messages
    base_url: https://api.anthropic.com/v1
    auth_kind: api_key
    api_key_env: ANTHROPIC_API_KEY
```
- **`memory_stores`**: Duplicate store names are rejected. Missing project memory stores are auto-provisioned at swarm launch.
- **`entrypoint`**: Optional if the swarm has 1 agent or a unique terminal sink (an agent that no other agent depends on). If multiple terminal sinks exist without an explicit `entrypoint`, validation fails.
- **`limits`**:
  - `max_total_agents`: `1..=64` (default `16`); must be `>=` the number of declared manifest agents.
  - `max_depth`: `1..=8` (default `2`); acts as a ceiling on every swarm agent's `max_depth` for subagents.
  - `max_messages_per_agent` accepts `1..=256` (default `64`). Each recipient counts its pending and delivered peer messages, including its initial task from `spawn_agent`. Human prompts and canceled inputs consume no slot. The database checks the quota and inserts the message together across workers.
  - `timeout_seconds`: `1..=3600` (default `300`).
- **`agents.<key>`**: Must specify **exactly one** of inline `config` OR external `config_file`. Self-dependencies and self-peer entries are rejected.

---

## 3. DAG Execution, Context Passing & Settlement

Cobordum validates the graph before registration and execution.

1. **Topological validation** uses Kahn's algorithm with lexicographical tie-breaking on ready agent keys. Unknown references, self-dependencies, and cycles are rejected before launch.
2. **Registration** assigns each root agent its own `AgentProfile` ID before the first turn. Display names use `swarm:<name>:<key>:<profile-uuid>` with a shortened prefix or a profile ID when needed. The report retains the original agent keys even when they have identical normalized spelling.
   - All `N` root agents count against `limits.max_total_agents` from the very first `spawn_agent` call.
   - Forward and bidirectional `peers` / `all_peers` resolve immediately to sibling profile IDs.
3. **Execution** proceeds in topological order.
   - For each agent in `execution_order`, Cobordum composes its prompt from:
     1. `[Upstream Swarm Context]` containing the latest outputs of every agent listed in `depends_on`
     2. The agent's `initial_message` (if set)
     3. The caller's `-m/--message` / `message` (only for the `entrypoint` agent)
   - After each stage, Cobordum waits for fixed-point settlement across all root agents and spawned subagents within the remaining `limits.timeout_seconds` budget and refreshes post-settlement outputs so downstream stages always see the latest responses.
   - If the timeout expires, Cobordum actively cancels all running agents in the swarm run and returns an error.
4. **Exact Token Aggregation**: The final `SwarmRunReport` sums exact input/output tokens across all root agents, peer exchanges, and spawned subagents.

### Reading the outcome

Check `report.outcome` across the whole swarm, including spawned children. Each participant contributes its latest turn to the result. Swarm audit entries use the same classification.

| Outcome | Meaning |
|---|---|
| `completed` | Each participant finished its latest turn normally or stayed idle without input. |
| `paused` | At least one agent is waiting for an interaction or an external tool result. |
| `incomplete` | At least one participant's latest turn failed, was refused, was interrupted or has no confirmed final answer. This outcome takes precedence over a pause. |

Inspect `activity_state` and `stop_reason` on both `agents[]` and `spawned_subagents[]`. An agent can remain active while waiting for approval. A pause has no final stop reason. Use a persistent workspace to keep its interaction available. Resolving an individual agent's interaction continues that agent. It does not rerun the swarm graph. If a direct dependency is paused or incomplete, the request returns a conflict before dispatching the dependent stage.

---

## 4. Peer Collaboration & Inter-Agent Authorization

### Strict Cross-Swarm Isolation (`peers` vs `all_peers`)

- Listing `peers: [researcher, reviewer]` or `all_peers: true` wires **only** the pre-allocated sibling `AgentProfile` IDs belonging to **that specific swarm run**.
- Cobordum **never** sets `all_project_agents: true` for `all_peers`, guaranteeing strict isolation between concurrent swarms running in the same project.
- Any agent with non-empty resolved peers automatically receives the implicit peer tools (`list_agents`, `read_agent`, `send_agent_message`) plus read-only storage tools (`storage_list`, `storage_read`, `storage_search`).

### Inter-Agent Authorization Lattice

Every inter-agent tool call is governed by deterministic, formally verified authorization rules:

| Caller → Target Relation | `list_agents` / `read_agent` | `send_agent_message` | `stop_agent` |
|---|---|---|---|
| **Different Org or Project** | Denied | Denied | Denied |
| **Self (`caller == target`)** | Denied | Denied | Denied |
| **Direct Child / Descendant** | Allowed | Allowed (if target is `active`) | **Allowed** |
| **Authorized Peer** | Allowed | Allowed (if target is `active`) | **Denied** (ancestor-only) |
| **Unauthorized Agent** | Denied | Denied | Denied |

Peers can read each other's turns and exchange messages while active, but **only an ancestor can stop a descendant**.

---

## 5. Modular Composition with `config_file`

Reuse standalone Agent YAML files across swarms with `config_file` instead of duplicating inline `config:` blocks. See [`examples/swarm-modular-factory.yaml`](../examples/swarm-modular-factory.yaml) referencing [`examples/agent-factory-worker.yaml`](../examples/agent-factory-worker.yaml):

```yaml
agents:
  builder:
    role: builder
    config_file: agent-factory-worker.yaml
    initial_message: >-
      Draft a concise implementation plan for adding a /health-summary endpoint and save it to
      /memory/factory-workspace/implementation.md.
```

Validate and run it:

```sh
cobordum swarm validate examples/swarm-modular-factory.yaml
cobordum swarm run examples/swarm-modular-factory.yaml --ephemeral
```

### Path Containment Rules

`config_file` paths are strictly validated:
- Must be **relative** (no leading `/` or `\`, no Windows drive prefix like `C:`).
- Cannot contain `..` traversal segments or control/NUL characters.
- When loaded by the CLI, the canonicalized file path must stay inside the swarm manifest's parent directory.
- When calling the HTTP API (`POST .../swarms/validate` or `POST .../swarms/run`), supply external file contents in the `external_configs` map keyed by the `config_file` path. (The CLI automatically packages `external_configs` for you in remote mode.)

---

## 6. Security: Taint Propagation & Dual-Sandbox Isolation

### Monotonic Taint Propagation

Cobordum tracks information-flow provenance with a 3-point join-semilattice: `trusted < internal < untrusted`.

- When a downstream swarm agent starts, Cobordum folds the taint level across **all** of its `depends_on` upstream agents (`upstream_taint = upstream_taint.join(dep.taint_level)`).
- Taint is also propagated monotonically across `spawn_agent` and `send_agent_message`.
- Taint can **never** be downgraded or laundered back from `untrusted` to `trusted` across agent hops.

### Upgrade-Only `sandbox_mode` Merge

`sandbox_mode` can be set at the swarm level (`dual_sandbox` or `direct`), per agent (`agents.<key>.sandbox_mode`), and via CLI `--sandbox-mode dual` or HTTP request `sandbox_mode`. Cobordum merges these settings monotonically (upgrade-only): **`dual_sandbox` always dominates `direct`**. Neither a per-agent setting nor a CLI/API override can downgrade a `dual_sandbox` swarm to `direct`.

For the full 5-agent `dual_sandbox` pipeline example, inspect [`examples/swarm-software-factory.yaml`](../examples/swarm-software-factory.yaml) and read [Security & Dual-Sandbox Design](./design/security-and-dual-sandbox.md).

---

## 7. Running Swarms Remotely & via HTTP API

### Remote CLI Mode

```sh
export COBORDUM_URL="http://localhost:8000"
export COBORDUM_TOKEN="cobordum_pat_v1_..."
export COBORDUM_ORG="org_..."
export COBORDUM_PROJECT="proj_..."

cobordum swarm run examples/swarm-modular-factory.yaml \
  -m "Include rollback criteria in the plan."
```

(As with `cobordum run`, local-only flags `--ephemeral` and `--allow-local-exec` are rejected when `--url` is set.)

### Direct HTTP API (`validate` and `run`)

```sh
# 1. Validate a swarm manifest (with optional external_configs map)
curl -sS -X POST \
  "$COBORDUM_URL/api/v1/orgs/$COBORDUM_ORG/projects/$COBORDUM_PROJECT/swarms/validate" \
  -H "Authorization: Bearer $COBORDUM_TOKEN" \
  -H "Content-Type: application/json" \
  -d "$(jq -n \
    --rawfile src examples/swarm-modular-factory.yaml \
    --rawfile worker examples/agent-factory-worker.yaml \
    '{
      source: $src,
      source_format: "yaml",
      external_configs: {"agent-factory-worker.yaml": $worker}
    }')" | jq .

# 2. Run a swarm manifest
curl -sS -X POST \
  "$COBORDUM_URL/api/v1/orgs/$COBORDUM_ORG/projects/$COBORDUM_PROJECT/swarms/run" \
  -H "Authorization: Bearer $COBORDUM_TOKEN" \
  -H "Content-Type: application/json" \
  -d "$(jq -n \
    --rawfile src examples/swarm-research-review.yaml \
    '{
      source: $src,
      source_format: "yaml",
      message: "Keep the executive summary under 150 words.",
      sandbox_mode: "dual_sandbox"
    }')" | jq '.report | {outcome, swarm_name, entrypoint, execution_order, total_input_tokens, total_output_tokens, total_latency_ms}'
```

The HTTP endpoint returns `201 Created` with `{"report": <SwarmRunReport>}` containing `outcome`, `swarm_name`, `effective_hash`, `entrypoint`, `execution_order`, `agents[]` (per-agent ID, profile ID, role, state, `final_response`, `invoked_tools`, `triggered_guardrails`, tokens, latency), `spawned_subagents[]`, `entrypoint_response`, `total_input_tokens`, `total_output_tokens`, and `total_latency_ms`.

---

## Related Guides & Examples

- [`examples/swarm-research-review.yaml`](../examples/swarm-research-review.yaml) — 3-agent researcher → reviewer → coordinator swarm with subagents and shared memory.
- [`examples/swarm-software-factory.yaml`](../examples/swarm-software-factory.yaml) — 5-agent Software Factory pipeline in `dual_sandbox` mode.
- [`examples/swarm-modular-factory.yaml`](../examples/swarm-modular-factory.yaml) — Modular swarm composing [`examples/agent-factory-worker.yaml`](../examples/agent-factory-worker.yaml) via `config_file`.
- [Building Software Factories](./software-factories.md) — End-to-end delivery pipelines with integrations, triggers, and eval gates.
- [Creating & Running Agents](./agents.md) — Full Agent YAML v1 and tool catalog reference.
- [Formal Verification & CI/CD Evidence](./design/formal-verification-and-evidence.md) — Z3 proofs for swarm DAG, authorization lattice, and taint invariants.
