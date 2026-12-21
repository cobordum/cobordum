# Multiple Installations, Multi-Tenancy, Instances & Remote Machines

> [Documentation Index](./README.md) · [Getting Started](./getting-started.md) · [Creating & Running Agents](./agents.md) · [Multi-Agent Swarms](./swarms.md) · [Building Software Factories](./software-factories.md) · [CLI & API Reference](./cli-and-api-reference.md)

Cobordum supports scaling horizontally across every operational boundary — from running completely isolated dev/staging/production installations, to multi-tenant Organizations and Projects inside a single deployment, to parallel agent and subagent instances, to fleets of remote BYO machines and cloud sandbox pools.

This guide covers all five patterns using exact flags, environment variables, API endpoints, and Kubernetes manifests implemented in Cobordum today.

## Table of Contents

- [1. Multiple Independent Installations](#1-multiple-independent-installations)
- [2. Multi-Tenant Isolation Within One Installation](#2-multi-tenant-isolation-within-one-installation)
- [3. Multiple Concurrent Agent Instances](#3-multiple-concurrent-agent-instances)
- [4. Multiple Remote Machines & Sandbox Pools](#4-multiple-remote-machines--sandbox-pools)
- [5. Kubernetes Multi-Environment Deployments](#5-kubernetes-multi-environment-deployments)

---

## 1. Multiple Independent Installations

A Cobordum **installation** is an isolated control plane backed by its own database (`sqlite://...` or `postgres://...`) and cryptographic key material. Running separate installations for local development, staging, and production ensures complete blast-radius isolation with zero shared state.

### Isolation Parameters

Every independent installation must isolate its storage, ports, public origin, and cryptographic keys:

| Concern | CLI Flag | Environment Variable | Isolation Rule |
|---|---|---|---|
| **Database** | `--database-url` | `COBORDUM_DATABASE_URL` | Distinct SQLite file (`sqlite://./dev.db?mode=rwc`) or dedicated PostgreSQL database/cluster. |
| **Public API / SSE / WS / MCP Port** | `--listen-addr` | `COBORDUM_LISTEN_ADDR` | Distinct host:port per co-located installation (default `0.0.0.0:8000`). |
| **Observability Port** | `--metrics-addr` | `COBORDUM_METRICS_ADDR` | Distinct internal port for `/metrics`, `/healthz`, `/readyz` (default `0.0.0.0:9090`). |
| **Public Origin** | `--public-url` | `COBORDUM_PUBLIC_URL` | Distinct base URL used for CORS, OIDC discovery, OAuth redirect validation, and daemon installer scripts. |
| **Hybrid PQC Signing Seed** | — | `COBORDUM_PQC_SIGNING_SEED_B64` (+ optional `COBORDUM_PQC_KEY_ID`) | **Unique 32-byte base64 seed per installation.** Signs audit checkpoints and Dual-Sandbox `ExecutionGrant`s (`Ed25519+ML-DSA-65`). Required whenever `COBORDUM_ALLOW_INSECURE_DEV_DEFAULTS=0`. |
| **Secret Envelope KEKs** | — | `COBORDUM_SECRET_ENCRYPTION_KEYS` + `COBORDUM_SECRET_ENCRYPTION_ACTIVE_KEY_ID` | **Unique JSON map of 32-byte base64 AES-256-GCM key-encryption keys per installation** (e.g., `'{"k1":"<base64-32-bytes>"}'`). |
| **Skill Archive Signing Key** | — | `COBORDUM_SKILL_DOWNLOAD_SIGNING_KEY` | **Unique >=32-byte key per installation** for signing short-lived skill archive downloads to daemons. |

### Pattern A: Dev (SQLite), Staging (Docker Compose), Production (Kubernetes)

**1. Local Development (zero-dependency SQLite single binary):**

```bash
# Runs API + Worker + Maintenance + Migrations in one process (dev defaults enabled)
cobordum serve \
  --database-url "sqlite://./cobordum-dev.db?mode=rwc" \
  --listen-addr 127.0.0.1:8000 \
  --metrics-addr 127.0.0.1:9090 \
  --public-url http://127.0.0.1:8000
```

You can run a second local installation side-by-side on the same workstation by overriding `--database-url`, `--listen-addr`, `--metrics-addr`, and `--public-url`:

```bash
cobordum serve \
  --database-url "sqlite://./cobordum-sandbox.db?mode=rwc" \
  --listen-addr 127.0.0.1:8100 \
  --metrics-addr 127.0.0.1:9190 \
  --public-url http://127.0.0.1:8100
```

**2. Staging (Docker Compose with PostgreSQL 17):**

[`compose.yaml`](../compose.yaml) runs PostgreSQL 17 and `cobordum serve` (zero Redis, zero S3, zero Nginx), defaulting to dev mode and not forwarding production cryptographic env vars into the container. For staging or non-dev Compose deployments (`COBORDUM_ALLOW_INSECURE_DEV_DEFAULTS=0`), generate unique 32-byte base64 keys and layer a `compose.staging.yaml` override:

```bash
# Generate unique 32-byte base64 cryptographic material for this installation
export COBORDUM_PQC_SIGNING_SEED_B64="$(openssl rand -base64 32)"
export COBORDUM_KEK_K1="$(openssl rand -base64 32)"
export COBORDUM_SECRET_ENCRYPTION_KEYS="{\"k1\":\"${COBORDUM_KEK_K1}\"}"
export COBORDUM_SKILL_DOWNLOAD_SIGNING_KEY="$(openssl rand -base64 32)"
```

```yaml
# compose.staging.yaml
services:
  cobordum:
    environment:
      COBORDUM_PUBLIC_URL: https://agents-staging.example.com
      COBORDUM_ALLOW_INSECURE_DEV_DEFAULTS: "0"
      COBORDUM_PQC_SIGNING_SEED_B64: ${COBORDUM_PQC_SIGNING_SEED_B64}
      COBORDUM_SECRET_ENCRYPTION_KEYS: ${COBORDUM_SECRET_ENCRYPTION_KEYS}
      COBORDUM_SECRET_ENCRYPTION_ACTIVE_KEY_ID: k1
      COBORDUM_SKILL_DOWNLOAD_SIGNING_KEY: ${COBORDUM_SKILL_DOWNLOAD_SIGNING_KEY}
```

```bash
COBORDUM_BIND_ADDR=0.0.0.0 \
docker compose -f compose.yaml -f compose.staging.yaml up -d
```

**3. Production (Kubernetes Kustomize + GHCR image):**

Deploy split `api`, `llm-worker`, `exec-worker`, `maintenance`, and `migrate` workloads using `deploy/k8s/overlays/production` (covered in [Section 5](#5-kubernetes-multi-environment-deployments)).

### Switching Target Installations from the CLI

`cobordum run`, `cobordum swarm run`, and `cobordum eval run` execute locally by default, or target any remote installation when `--url` (or `COBORDUM_URL`) is set. Switch between installations using environment variables or shell profiles:

```bash
# Target Staging installation
export COBORDUM_URL="https://agents-staging.example.com"
export COBORDUM_TOKEN="cobordum_pat_v1_<43-char-base62>_<6-char-crc32>"
export COBORDUM_ORG="org_..."
export COBORDUM_PROJECT="proj_..."

cobordum run examples/agent-assistant.yaml -m "Summarize open tasks"
cobordum swarm run examples/swarm-software-factory.yaml
cobordum eval run examples/agent-factory-worker.yaml --suite examples/eval-software-factory.yaml
```

You can also pass `--url`, `--token`, `--org`, and `--project` explicitly on any individual command to override the environment without mutating your shell session.

---

## 2. Multi-Tenant Isolation Within One Installation

A single Cobordum installation enforces strict multi-tenant isolation across **Organizations (`org_...`)** and **Projects (`proj_...`)**. Every HTTP handler verifies tenant scope (`org_id`, `project_id`, `parent_id`) before returning or mutating any resource, preventing cross-tenant IDORs.

```mermaid
flowchart TD
    Inst["Cobordum Installation (DB + KEK Ring + PQC Seed)"]
    Inst --> OrgA["Organization A (org_...)"]
    Inst --> OrgB["Organization B (org_...)"]

    OrgA --> OrgRes["Org Resources: Members, Org API Keys, Secrets, Skills, Model Providers, Machines & Pools, Budgets"]
    OrgA --> Proj1["Project: Platform (proj_...)"]
    OrgA --> Proj2["Project: Customer Ops (proj_...)"]

    OrgRes -. "Explicit Grants (SecretGrant, SkillGrant, ModelGrant, MachineGrant, PoolGrant)" .-> Proj1
    OrgRes -. "Explicit Grants" .-> Proj2

    Proj1 --> Agents1["Agent Profiles, Agents, Memory Stores, Cron Triggers, Webhooks, Integrations, Evals"]
    Proj2 --> Agents2["Agent Profiles, Agents, Memory Stores, Cron Triggers, Webhooks, Integrations, Evals"]
```

### RBAC Roles & Principal Isolation

Cobordum enforces a transitive Action Implication DAG (see [Security & Dual-Sandbox Design](./design/security-and-dual-sandbox.md)) across three principal kinds (`user`, `org_api_key`, `machine_daemon`):

| Scope | Role | Capabilities |
|---|---|---|
| **Organization** | `owner` | Full org ownership (`OrgOwn`), including managing/removing other owners (last-owner protection prevents removing or demoting the final owner) and deleting the org. **Cannot be assigned to Org API Keys.** |
| **Organization** | `admin` | Org management (`OrgManage`), org secrets, machine/pool management, budgets, audit log viewing/verification, member & project management. Inherits `project:admin` across all projects in the org. |
| **Organization** | `member` | Org read access (`OrgRead`). Sees only projects where explicitly granted a project role. |
| **Project** | `admin` | Full project access management (`ProjectAccessManage`), project management (`ProjectManage`), project secrets, and agent operations (`AgentOperate`). |
| **Project** | `developer` | Project management (`ProjectManage`: configs, profiles, memory stores, cron triggers, webhooks, integrations, eval suites, learning cycles, project secrets, running swarms) and agent operations (`AgentOperate`). |
| **Project** | `operator` | Project read (`ProjectRead`) and agent operations (`AgentOperate`: launch/cancel/input agents, resolve interactions, run existing eval suites). Cannot run swarms (`POST .../swarms/run` requires both `AgentOperate` and `ProjectManage`, i.e., `developer` or `admin`). |
| **Project** | `viewer` | Read-only access (`ProjectRead`, `AgentRead`). |

> **Security invariant:** `machine_daemon` principals **never** hold organization or project API roles — they are strictly confined to `/api/v1/daemon/*` endpoints.

### Organization API Keys for CI/CD & Automation

Create scoped non-human keys (`cobordum_org_v1_...`) per team or automation pipeline. Because `org_api_key` principals can never hold `owner`, assign `admin` or `member`, then grant specific project roles via `PUT /api/v1/orgs/{orgID}/api-keys/{keyID}/projects/{projectID}`:

```bash
# 1. Create a member-level Org API Key (cannot use role="owner")
curl -sS -X POST "${COBORDUM_URL}/api/v1/orgs/${COBORDUM_ORG}/api-keys" \
  -H "Authorization: Bearer ${COBORDUM_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"name":"ci-factory-bot","role":"member"}'
# Returns {"api_key": {"id": "oak_..."}, "token": "cobordum_org_v1_..."}

# 2. Scope that key exclusively to one project as `developer`
curl -sS -X PUT "${COBORDUM_URL}/api/v1/orgs/${COBORDUM_ORG}/api-keys/oak_.../projects/${COBORDUM_PROJECT}" \
  -H "Authorization: Bearer ${COBORDUM_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"role":"developer"}'
```

### Secret Ownership & Explicit Project Grants

Secrets are AES-256-GCM envelope-encrypted with pinned canonical AAD (`org_id`, `secret_id`, `version_id`, `version_number`, `kind`, `payload_keys`) and plaintext is **never** returned by the HTTP API.

Secrets support three ownership scopes (`owner_kind`):
- **`org`**: Managed by org admins; invisible to projects until explicitly shared via a **`SecretGrant`**.
- **`project`**: Owned by a single project (`owner_project_id`); never accessible from org-level resources or sibling projects.
- **`user`**: Owned by an individual user; filtered out of listings for other users.

```bash
# Create an org-owned secret
curl -sS -X POST "${COBORDUM_URL}/api/v1/orgs/${COBORDUM_ORG}/secrets" \
  -H "Authorization: Bearer ${COBORDUM_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "openai-prod-key",
    "kind": "generic",
    "owner_kind": "org",
    "payload": {"value": "sk-..."}
  }'

# Grant that org secret to a specific project (SecretGrant)
curl -sS -X POST "${COBORDUM_URL}/api/v1/orgs/${COBORDUM_ORG}/secrets/sec_.../grants" \
  -H "Authorization: Bearer ${COBORDUM_TOKEN}" \
  -H "Content-Type: application/json" \
  -d "{\"project_id\":\"${COBORDUM_PROJECT}\"}"
```

### Model Grants & Hierarchical Spend Budgets

To isolate LLM spend and model access across tenant projects:

1. **Model Grants (`model-grants`)**: Configure model providers and models at the org level, then grant specific configured models to each project with optional per-turn token ceilings:

```bash
curl -sS -X POST "${COBORDUM_URL}/api/v1/orgs/${COBORDUM_ORG}/projects/${COBORDUM_PROJECT}/model-grants" \
  -H "Authorization: Bearer ${COBORDUM_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "configured_model_id": "mdl_...",
    "enabled": true,
    "max_tokens_per_turn": 4096,
    "notes": "Staging project cap"
  }'
```

2. **Hierarchical Budgets (`budgets`)**: Enforce hard USD caps evaluated broadest-scope-first: **`org` > `project` > `profile` > `agent`**, over `day`, `week`, `month`, or `lifetime` UTC windows. If an active budget applies to a model with no configured pricing (and non-zero pricing), execution fails closed with a `budget_model_unpriced` error.

```bash
# Org-wide monthly cap
curl -sS -X POST "${COBORDUM_URL}/api/v1/orgs/${COBORDUM_ORG}/budgets" \
  -H "Authorization: Bearer ${COBORDUM_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"scope":"org","interval":"month","amount_usd":"500.00"}'

# Project-level daily cap
curl -sS -X POST "${COBORDUM_URL}/api/v1/orgs/${COBORDUM_ORG}/budgets" \
  -H "Authorization: Bearer ${COBORDUM_TOKEN}" \
  -H "Content-Type: application/json" \
  -d "{\"scope\":\"project\",\"project_id\":\"${COBORDUM_PROJECT}\",\"interval\":\"day\",\"amount_usd\":\"25.00\"}"
```

---

## 3. Multiple Concurrent Agent Instances

Within a single project, Cobordum supports running many independent agent instances simultaneously as well as spawning bounded parallel subagent pools.

### Independent Agent Instances & Isolated Peer Groups

- **Multiple launches per project**: Each `POST /api/v1/orgs/{orgID}/projects/{projectID}/agents` (or `cobordum run`) creates a distinct agent instance (`agt_...`) with its own event log, turn history, and execution lease. Multiple instances can share an `AgentProfile` (`aprf_...`) or use distinct `AgentConfig` (`acfg_...`) revisions.
- **Isolated peer groups**: By default, agents in the same project cannot read or message one another. To form isolated collaboration groups within a project, configure `agents:` in Agent YAML (or `peers:` / `all_peers: true` in Swarm YAML):
  - `agents.agent_ids: [...]` or `agents.agent_profile_ids: [...]` restricts `list_agents`, `read_agent`, and `send_agent_message` strictly to the declared peer group.
  - `agents.all_project_agents: true` opts into project-wide peer visibility.

### Parallel Subagent Pools

An agent can dynamically spawn bounded pools of worker subagents via `spawn_agent` using `subagents.<key>.max_instances`, `max_subagents`, and `max_depth` (`1..=8`, clamped so subagents can never exceed their parent's depth ceiling).

See the runnable example [`examples/agent-multi-instance-triage.yaml`](../examples/agent-multi-instance-triage.yaml), which spawns up to 4 concurrent `log_analyst` instances and up to 2 `remediation_drafter` instances (capped at `max_subagents: 6` and `max_depth: 2`), sharing the `incident-triage` memory store while gating `run_command` behind `always_ask` and denying `delete_machine`:

```bash
# Validate the multi-instance agent manifest
cobordum validate examples/agent-multi-instance-triage.yaml --json

# Run locally (ephemeral SQLite) against Ollama
cobordum run examples/agent-multi-instance-triage.yaml \
  --ephemeral \
  --memory-store incident-triage \
  -m "Triage elevated 502 errors across api-gateway, auth-svc, and billing-svc."
```

> **Subagent least-privilege derivation:** When a parent spawns a `type: self` subagent, Cobordum strips `git_credentials` and sensitive parent-only orchestration/integration controls from the derived child config and enforces `current_depth < effective_max_depth`.

---

## 4. Multiple Remote Machines & Sandbox Pools

Cobordum supports two machine topologies at the organization level, shared selectively into projects via `machine-grants` and `machine-pool-grants`:

1. **BYO (Bring-Your-Own) Machines** running the standalone outbound `cobordum-daemon` binary (zero inbound firewall ports or SSH keys required).
2. **Managed Cloud/Container Sandbox Pools** across 14 real HTTP REST providers.

### Connecting BYO Machines (`cobordum-daemon`)

**Step 1: Register the machine and mint its `cobordum_daemon_v1_...` token** (both `/machines` and `/machines/connect` map to the same creation handler):

```bash
curl -sS -X POST "${COBORDUM_URL}/api/v1/orgs/${COBORDUM_ORG}/machines" \
  -H "Authorization: Bearer ${COBORDUM_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"name":"build-host-eu-1"}'
# Returns:
# {
#   "machine": {"id": "mch_...", "kind": "byo", "status": "offline", ...},
#   "daemon_token_id": "mdt_...",
#   "daemon_token": "cobordum_daemon_v1_<43-char-base62>_<6-char-crc32>"
# }
```

Grant the machine to any project that should access it:

```bash
curl -sS -X POST "${COBORDUM_URL}/api/v1/orgs/${COBORDUM_ORG}/projects/${COBORDUM_PROJECT}/machine-grants" \
  -H "Authorization: Bearer ${COBORDUM_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"machine_id":"mch_...","notes":"EU build runner"}'
```

**Step 2: Install and start `cobordum-daemon` on the remote host:**

Option A — via the control plane's SHA-256-verifying install script (`GET /install/cobordum-daemon.sh`):

```bash
curl -fsSL "${COBORDUM_URL}/install/cobordum-daemon.sh" | \
  COBORDUM_MACHINE_TOKEN="cobordum_daemon_v1_..." sh
```

Option B — directly with a pre-installed `cobordum-daemon` binary:

```bash
export COBORDUM_API_URL="${COBORDUM_URL}/api/v1"
export COBORDUM_MACHINE_TOKEN="cobordum_daemon_v1_..."

# Persist atomic 0600 config under ~/.cobordum-daemon and start background daemon
cobordum-daemon install

# Or run in the foreground (e.g., under systemd / launchd / Docker)
cobordum-daemon start --no-service
```

To enforce cryptographic verification of Dual-Sandbox PQC grants (`Ed25519+ML-DSA-65`) on incoming `ProcessOffer` frames, fetch `/api/v1/pqc/public-keys` and pin the broker public key:

```bash
curl -fsSL "${COBORDUM_URL}/api/v1/pqc/public-keys" -o /etc/cobordum/broker-pubkeys.json

cobordum-daemon \
  --require-pqc-grants \
  --broker-pubkey-json @/etc/cobordum/broker-pubkeys.json \
  start --no-service
```

### Running Multiple `cobordum-daemon` Instances Side-by-Side on One Host

You can connect the same physical host or VM to multiple Cobordum installations, organizations, or isolated machine identities by giving each daemon instance its own `--state-dir` (`COBORDUM_DAEMON_STATE_DIR`) and `--ipc-socket` (`COBORDUM_DAEMON_IPC_SOCK`):

```bash
# Instance 1: Staging org machine
COBORDUM_API_URL="https://agents-staging.example.com/api/v1" \
COBORDUM_MACHINE_TOKEN="cobordum_daemon_v1_STAGING_..." \
COBORDUM_DAEMON_STATE_DIR="/var/lib/cobordum-daemon/staging" \
COBORDUM_DAEMON_IPC_SOCK="/var/lib/cobordum-daemon/staging/daemon.sock" \
cobordum-daemon install

# Instance 2: Production org machine (with strict PQC grant verification)
COBORDUM_API_URL="https://agents.example.com/api/v1" \
COBORDUM_MACHINE_TOKEN="cobordum_daemon_v1_PROD_..." \
COBORDUM_DAEMON_STATE_DIR="/var/lib/cobordum-daemon/prod" \
COBORDUM_DAEMON_IPC_SOCK="/var/lib/cobordum-daemon/prod/daemon.sock" \
COBORDUM_REQUIRE_PQC_GRANTS=true \
COBORDUM_BROKER_PUBKEY_JSON="@/etc/cobordum/prod-broker-pubkeys.json" \
cobordum-daemon install

# Inspect each instance independently
cobordum-daemon --state-dir /var/lib/cobordum-daemon/staging status
cobordum-daemon --state-dir /var/lib/cobordum-daemon/prod status
```

Each instance maintains its own `0o700` state directory (`config.json` with `0o600`, PID file, `skills/` cache, and Unix domain IPC socket — defaulting to `<state-dir>/daemon.sock`).

### Important Implementation Boundary: What `cobordum-daemon` Executes Today vs. `run_command`

> [!IMPORTANT]
> Be clear about the exact execution path implemented today (see [System Architecture](./design/architecture.md) for protocol details):
>
> - **What `cobordum-daemon` handles over outbound WebSocket (`GET /api/v1/daemon/runtimes/{runtimeID}/socket`) today:**
>   - Outbound runtime registration (`POST /api/v1/daemon/bootstrap`, `POST /api/v1/daemon/runtimes`), heartbeats (`Heartbeat`/`HeartbeatAck` staleness detection), and exponential-backoff reconnects.
>   - Daemon-side `ProcessOffer` execution (including PQC `ExecutionGrant` + `ExecutionIntent` verification under `--require-pqc-grants`, replay protection, and 1 MiB bounded output capture) and `ProcessTerminate` (`stop_process`).
>   - Signed **skill archive delivery** (`SkillOffer` -> `GET /api/v1/daemon/skills/{skillID}/archive` -> `SkillReport`).
>   - Local Unix domain socket IPC tool calls via **`cobordum-daemon call <tool> [json]`** (`ToolCallOffer` <-> `ToolCallReport`).
>   - `ActionOffer` frames for `action_kind` values `"write_stdin"`/`"stdin"` and `"stop"`/`"kill"`/`"terminate"`/`"signal"`.
> - **Current control-plane / daemon dispatch boundaries:**
>   - The control plane dispatches `ActionOffer` frames with `action_kind` `"write"` (`write_process`), `"storage_upload"`, and `"storage_download"`, for which `cobordum-daemon` currently returns `unsupported action_kind`.
>   - The built-in `run_command` tool currently executes locally on the worker host (gated by `COBORDUM_ALLOW_LOCAL_HOST_EXEC=1` or `--allow-local-exec` on `cobordum run` / `swarm run` / `eval run`) rather than dispatching `ProcessOffer` over the daemon WebSocket hub. When `machine_id` is passed to `run_command`, Cobordum verifies the agent's machine grant before executing locally and records the resulting process record. Do **not** assume `run_command` ships shell commands over the daemon WebSocket until remote `ProcessOffer` dispatch is wired into `run_command`.

### Managed Machine Pool Providers (14 Real HTTP REST Providers)

Cobordum includes a unified SSRF-hardened REST adapter for **all 14** sandbox providers:

| Provider (`provider`) | Default API Endpoint | Auth Scheme | Sleep / Wake Supported |
|---|---|---|---|
| `agent37` | `https://api.agent37.ai` | Bearer | No |
| `arker` | `https://us-east.arker.ai/api` | Bearer | Yes |
| `blaxel` | `https://api.blaxel.ai` | Dual Bearer headers (`Authorization: Bearer <token>` and `X-Blaxel-Authorization: Bearer <token>`) using the single primary token | Yes |
| `boxd` | `https://api.boxd.dev` | Bearer | Yes |
| `createos` | `https://api.sb.createos.sh` | Bearer | Yes |
| `daytona` | `https://app.daytona.io/api` | Bearer | No |
| `docker` | `https://127.0.0.1:2376` | Bearer (**requires `COBORDUM_DOCKER_POOLS_ENABLED=1`**) | No |
| `e2b` | `https://api.e2b.app` | `X-API-Key` | No |
| `freestyle` | `https://api.freestyle.sh/v5` | Bearer | Yes |
| `modal` | `https://api.modal.com` | Modal Key + Secret | No |
| `novita` | `https://us-phx-1.sandbox.novita.ai` | Bearer | No |
| `superserve` | `https://api.superserve.dev` | Bearer | No |
| `tenki` | `https://api.tenki.cloud` | Bearer | No |
| `unikraft` | `https://api.fra0.unikraft.cloud` | Bearer | Yes |

**Creating, testing, and granting a machine pool:**

```bash
# 1. Store provider API key as an org-owned secret
curl -sS -X POST "${COBORDUM_URL}/api/v1/orgs/${COBORDUM_ORG}/secrets" \
  -H "Authorization: Bearer ${COBORDUM_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"name":"e2b-api-key","kind":"generic","owner_kind":"org","payload":{"value":"e2b_..."}}'

# 2. Verify provider connectivity before creating the pool
curl -sS -X POST "${COBORDUM_URL}/api/v1/orgs/${COBORDUM_ORG}/machine-pools/check-connection" \
  -H "Authorization: Bearer ${COBORDUM_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "e2b-prod-pool",
    "provider": "e2b",
    "provider_config": {"template_id": "base"},
    "provider_auth_secret_id": "sec_..."
  }'

# 3. Create the pool and grant it to a project
curl -sS -X POST "${COBORDUM_URL}/api/v1/orgs/${COBORDUM_ORG}/machine-pools" \
  -H "Authorization: Bearer ${COBORDUM_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "e2b-prod-pool",
    "provider": "e2b",
    "provider_config": {"template_id": "base"},
    "provider_auth_secret_id": "sec_..."
  }'

curl -sS -X POST "${COBORDUM_URL}/api/v1/orgs/${COBORDUM_ORG}/projects/${COBORDUM_PROJECT}/machine-pool-grants" \
  -H "Authorization: Bearer ${COBORDUM_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"machine_pool_id":"mpo_...","max_machines":10}'
```

### Attaching Machines & Pools in Agent YAML (`machine_sources`)

Once a BYO machine (`machine-grants`) or sandbox pool (`machine-pool-grants`) is granted to a project, attach it declaratively to an agent via `machine_sources:` in Agent YAML (see [Creating & Running Agents](./agents.md)):

```yaml
machine_sources:
  - machine_name: build-host-eu-1
    cwd: /workspace/repo
    description: Persistent EU build host
  - machine_pool_name: e2b-prod-pool
    max_machines: 4
    initial_num_machines: 1
    delete_after_idle_minutes: 15
    description: On-demand E2B sandboxes
```

**Notes on Docker pools & offline dev simulation:**
- **Docker pools** are disabled by default and return `403 Forbidden` unless `COBORDUM_DOCKER_POOLS_ENABLED=1` is set on the control plane (and private endpoints are explicitly allowlisted via `COBORDUM_PRIVATE_ENDPOINT_CIDRS` when running outside dev defaults).
- **Offline CI / dev simulation (`"mode": "local_simulated"`)** is disabled by default (`allow_simulated_providers = false`). It can only be enabled when **both** `COBORDUM_ALLOW_INSECURE_DEV_DEFAULTS=1` and `COBORDUM_ALLOW_SIMULATED_PROVIDERS=1` are set.

---

## 5. Kubernetes Multi-Environment Deployments

Cobordum ships production-ready **Kustomize** manifests under [`deploy/k8s/`](../deploy/k8s/).

> **Packaging note:** There is currently **no Helm chart** implemented (`deploy/helm/cobordum/` is an empty placeholder directory). Deploy Kubernetes environments using Kustomize (`kubectl apply -k`), Docker/GHCR images (`ghcr.io/cobordum/cobordum`), Docker Compose (`compose.yaml`), or the standalone `cobordum` binary.

### Split Workload Roles

All Kubernetes pods run the exact same `cobordum` binary with different subcommands:

| Workload | Command | Purpose & Scaling |
|---|---|---|
| `migrate` Job | `cobordum migrate` | One-shot idempotent SQL schema migration job before rollout. |
| `api` Deployment | `cobordum api` | Stateless HTTP/SSE/WS/MCP control plane (`:8000` public + `:9090` internal `/metrics`, `/healthz`, `/readyz`). Scales horizontally behind Ingress or Gateway API. |
| `worker` Deployment | `cobordum worker` | Unified direct-mode execution worker (used in `base`, `local-kind`, and `gateway-api` overlays). |
| `llm-worker` Deployment | `cobordum llm-worker --sandbox-mode dual` | **Dual-Sandbox Zone A** (LLM reasoning only). Zero local exec, zero machine providers, zero outbound MCP/web adapters; mounts only `cobordum-llm-secrets`. |
| `exec-worker` Deployment | `cobordum exec-worker --sandbox-mode dual` | **Dual-Sandbox Zone B** (tool execution only). Zero LLM provider keys; verifies PQC `ExecutionGrant`s; mounts only `cobordum-exec-secrets`. |
| `maintenance` Deployment | `cobordum maintenance` | Runs all 30 periodic maintenance jobs under a lease-based leader lock in the `maintenance_leases` SQL table (30-second TTL atomic upsert, working identically on both SQLite and PostgreSQL; safe with multiple replicas). |

> [!WARNING]
> **Split-Process Completeness:** Running `cobordum api` alone will **not** execute asynchronous agent turns or fire cron triggers. In split-workload deployments, you **must** also run:
> - `cobordum worker` (in `direct` mode), **or both** `cobordum llm-worker` **and** `cobordum exec-worker` together (in `dual` mode — running Zone A without Zone B causes Zone A to time out after 60 seconds waiting for Zone B execution receipts), **AND**
> - `cobordum maintenance` (for cron triggers, lock reaping, webhook/OTel delivery, and cleanup jobs).

### Built-In Kustomize Overlays

| Overlay Path | Included Resources & Behavior |
|---|---|
| `deploy/k8s/overlays/local-kind` | Base + in-cluster local Postgres (`postgres-local.yaml`) + dev Secret (`secret-local.yaml`); patches `COBORDUM_ALLOW_INSECURE_DEV_DEFAULTS="1"` and `COBORDUM_PUBLIC_URL="http://localhost:8000"`. |
| `deploy/k8s/overlays/gateway-api` | Base + `deploy/k8s/gateway-api` component (`HTTPRoute` with Kubernetes Gateway API). |
| `deploy/k8s/overlays/production` | Base + `deploy/k8s/dual-sandbox` (`cobordum-llm-worker` & `cobordum-exec-worker` Deployments + PDBs), sets `COBORDUM_SANDBOX_MODE="dual"`, and deletes the unified `cobordum-worker` Deployment and HPA. |

```bash
# Deploy local kind cluster
kubectl apply -k deploy/k8s/overlays/local-kind

# Preview production Dual-Sandbox manifests
kubectl kustomize deploy/k8s/overlays/production
```

### Multi-Namespace Overlay Pattern (Staging + Production in One Cluster)

To deploy multiple isolated installations into separate namespaces in the same Kubernetes cluster, create environment overlays that set `namespace:` and override `COBORDUM_PUBLIC_URL` while sourcing distinct secrets via ExternalSecrets / SealedSecrets / Vault:

```yaml
# deploy/k8s/overlays/staging/kustomization.yaml (example pattern)
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
namespace: cobordum-staging
resources:
  - ../../overlays/production
patches:
  - target:
      kind: Namespace
      name: cobordum
    patch: |-
      - op: replace
        path: /metadata/name
        value: cobordum-staging
  - target:
      kind: ConfigMap
      name: cobordum-config
    patch: |-
      - op: replace
        path: /data/COBORDUM_PUBLIC_URL
        value: "https://agents-staging.example.com"
```

Inject completely independent `cobordum-secrets`, `cobordum-llm-secrets`, and `cobordum-exec-secrets` into each namespace (see [`deploy/k8s/base/secret.example.yaml`](../deploy/k8s/base/secret.example.yaml) and [`deploy/k8s/dual-sandbox/secrets.example.yaml`](../deploy/k8s/dual-sandbox/secrets.example.yaml)). Note that [`deploy/k8s/dual-sandbox/secrets.example.yaml`](../deploy/k8s/dual-sandbox/secrets.example.yaml) configures `cobordum-llm-secrets` using `COBORDUM_LLM_SECRET_ENCRYPTION_KEYS` + `COBORDUM_LLM_SECRET_ENCRYPTION_ACTIVE_KEY_ID` (and optional `COBORDUM_LLM_PROVIDER_KEYS_JSON`), because Zone A (`cobordum-llm-worker`) ignores `COBORDUM_SECRET_ENCRYPTION_KEYS` and restricts decryption strictly to generic LLM provider secrets — ensuring Zone A never holds execution, skill, or OAuth key-encryption keys.

---

## Next Steps

- Compose multi-agent delivery pipelines in [Building Software Factories](./software-factories.md).
- Review Dual-Sandbox cryptographic boundaries in [Security & Dual-Sandbox Design](./design/security-and-dual-sandbox.md).
- Look up every CLI flag, env var, and API group in [CLI & API Reference](./cli-and-api-reference.md).
