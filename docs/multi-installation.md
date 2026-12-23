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
| **Observability Port** | `--metrics-addr` | `COBORDUM_METRICS_ADDR` | Distinct internal port for `/metrics`, `/healthz`, `/readyz` (default `0.0.0.0:9090` for `serve` and `api`, off for the other roles). |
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

### Membership and project visibility

Use `GET /api/v1/orgs/{orgID}/projects` to list visible projects. The list and the individual project endpoint return the same `access` flags for reading, managing the project, managing grants and operating agents. Explicit project grants appear under `/members/{userID}/projects` and `/api-keys/{keyID}/projects`. Owners and admins inherit project permissions even when those grant lists are empty.

`GET /api/v1/orgs/{orgID}/members/me` returns the member's active assistant when its project is readable. A missing, archived or inaccessible assistant appears as `null`. Send `PATCH` to the same URL with `{"welcome_pending": false}` to dismiss the welcome screen or `{"display_name": "Alex"}` to change the account and membership display name.

The organization overview at `GET /api/v1/orgs/{orgID}/overview` shows up to 200 projects ordered by activity. Its recent lists include up to 20 active top-level agents and 20 profiles selected across all visible projects. Profile launch counts include archived top-level agents. Projects disappear from the overview after deletion.

When updating a membership or API key, omit fields you want to keep. To update an external actor, repeat the same `provider_user_id` and `provider_tenant_id` (if used). Omitted actor attributes stay unchanged. Send `"display_name": ""` to clear the name or `"metadata": {}` to clear the metadata. All three operations reject the entire update if an optional field is `null`.

### Organization API Keys for CI/CD & Automation

Create scoped non-human keys (`cobordum_org_v1_...`) per team or automation pipeline. Because `org_api_key` principals can never hold `owner`, assign `admin` or `member`, then grant specific project roles via `PUT /api/v1/orgs/{orgID}/api-keys/{keyID}/projects/{projectID}`:

```bash
# 1. Create a member-level Org API Key (cannot use role="owner")
curl -sS -X POST "${COBORDUM_URL}/api/v1/orgs/${COBORDUM_ORG}/api-keys" \
  -H "Authorization: Bearer ${COBORDUM_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"name":"ci-factory-bot","org_role":"member"}'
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

2. **Spend budgets** apply to the organization, project, profile or agent. Before dispatch, Cobordum compares committed spend with each applicable limit, starting with the broadest scope. Windows use UTC days, weeks starting Monday, calendar months or the entire lifetime. In-flight requests can complete after the limit is reached, so final spend can exceed it, unless the budget sets [`reserve_estimated_cost`](./agents.md#cost-budgets). An explicit zero price permits free calls. Missing prices block calls under a budget.

```bash
# Organization monthly budget
curl -fsS -X POST "${COBORDUM_URL}/api/v1/orgs/${COBORDUM_ORG}/budgets" \
  -H "Authorization: Bearer ${COBORDUM_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"scope":{"type":"org"},"interval":"month","amount_usd":"500.00"}'

# Project daily budget
jq -nc --arg project "$COBORDUM_PROJECT" \
  '{scope:{type:"project",project_id:$project},interval:"day",amount_usd:"25.00"}' | \
  curl -fsS -X POST "${COBORDUM_URL}/api/v1/orgs/${COBORDUM_ORG}/budgets" \
    -H "Authorization: Bearer ${COBORDUM_TOKEN}" \
    -H "Content-Type: application/json" --data-binary @-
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
2. **Managed Cloud/Container Sandbox Pools** through the REST APIs of the providers below.

### Connecting BYO Machines (`cobordum-daemon`)

**Step 1. Register the machine and mint its daemon token.**

```bash
curl -sS -X POST "${COBORDUM_URL}/api/v1/orgs/${COBORDUM_ORG}/machines/connect" \
  -H "Authorization: Bearer ${COBORDUM_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"display_name":"build-host-eu-1","token_name":"eu-runner"}'
```

The response contains `machine`, the one-time `token`, its `token_record` and `project_grants`. Store the token securely for the daemon. To grant access during registration, include `project_ids` with up to 100 unique project IDs. The machine, token record and grants commit together. Alternatively, grant access later by using the returned machine ID.

```bash
curl -sS -X POST "${COBORDUM_URL}/api/v1/orgs/${COBORDUM_ORG}/projects/${COBORDUM_PROJECT}/machine-grants" \
  -H "Authorization: Bearer ${COBORDUM_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"machine_id":"mch_...","description":"EU build runner"}'
```

To create a machine record without issuing a token, send `display_name` to `POST /machines`. Creation and grant requests accept an `Idempotency-Key`. A delayed retry after deletion returns HTTP 409, even if a replacement now has the same name. Use a fresh key for a new record. Token issuance rejects replay keys. Only BYO machines support manual daemon tokens. Revocation returns the updated token record with HTTP 200.

Older clients sending `name` to either creation route still enroll immediately and receive `daemon_token` and `daemon_token_id`. Grants also accept `notes` as an alias for `description`. Send only one spelling per field.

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

Each instance maintains its own `0o700` state directory (`config.json` with `0o600`, `daemon.lock`, PID file, `skills/` cache, and Unix domain IPC socket — defaulting to `<state-dir>/daemon.sock`).

### Important Implementation Boundary: What `cobordum-daemon` Executes Today vs. `run_command`

An agent with `machine_sources` runs commands over the selected machine's outbound WebSocket. The agent needs an active project grant, an online machine and a live connection to any API process of the installation. Workers reach that process through the shared database. Use `machine_id` when multiple targets are online or when dual sandbox grants are enabled. Missing, disabled and disconnected targets fail the request. The local execution option applies only to commands without `machine_id` or machine sources.

1. The daemon bootstraps, registers a runtime and connects to `GET /api/v1/daemon/runtimes/{runtimeID}/socket`. A replacement registration invalidates earlier sessions.
2. `run_command` sends a `ProcessOffer`. The daemon accepts after spawn and returns a final report with output and exit status. The command deadline is 30 seconds. Set `wait_ms` from 0 to 30,000 to choose how long the tool waits before returning the process ID and current state. A command that leaves a background job behind is finished when the command itself exits. The report has the output up to 2 seconds later. The job keeps running.
3. `write_process` sends UTF-8 bytes to stdin. Include a newline when the program reads lines. `stop_process` can interrupt a Unix process group or terminate a process. Use `read_process` or `watch_process` for the final outcome. A lost session can leave it `unknown`.

The daemon also accepts skill offers. Its current process interface supports pipes only. Machine file-transfer tools and daemon-initiated programmatic execution return explicit errors. See [System Architecture](./design/architecture.md#command-execution-and-process-outcomes) for the transport and ownership checks.

### Managed Machine Pool Providers

Cobordum creates machines through the REST APIs of these sandbox providers. The end-to-end suite runs only Docker. The others follow the published API documentation and are tested against mock servers, never against a live account, so try a pool before you depend on it:

| Provider (`provider`) | Default API Endpoint | Auth Scheme | Sleep / Wake Supported |
|---|---|---|---|
| `agent37` | `https://api.agent37.com` | Bearer | No |
| `blaxel` | `https://api.blaxel.ai` | Dual Bearer headers (`Authorization: Bearer <token>` and `X-Blaxel-Authorization: Bearer <token>`) using the single primary token | Yes |
| `daytona` | `https://app.daytona.io/api` | Bearer | No |
| `docker` | The socket in `COBORDUM_DOCKER_SOCKET`, else `https://127.0.0.1:2376` | None for the socket, else Bearer (**requires `COBORDUM_DOCKER_POOLS_ENABLED=1`**) | No |
| `e2b` | `https://api.e2b.app` | `X-API-Key` | No |
| `novita` | `https://api.us-phx-1.sandbox.novita.ai` | `X-API-Key` | No |
| `superserve` | `https://api.superserve.ai` | `X-API-Key` | No |
| `unikraft` | `https://api.fra.unikraft.cloud` | Bearer | Yes |

`arker`, `boxd`, `createos`, `freestyle`, `modal` and `tenki` have no default endpoint. Their public APIs are gRPC only, or cannot give a new sandbox the variables of its daemon. Creating such a pool fails unless `api_base_url` in `provider_config` names your own gateway that accepts the adapter's requests.

The adapter passes `COBORDUM_API_URL` and `COBORDUM_MACHINE_TOKEN` as variables, and the machine must be able to reach that URL.

**E2B:** the template needs `cobordum-daemon` in its `PATH` and no start command. E2B gives the variables only to commands started through its API, so Cobordum starts the daemon that way once the sandbox exists. It runs as the template's default user and logs to `/tmp/cobordum-daemon.log`. A sandbox where it cannot start is deleted. E2B's `base` template does not contain the daemon. Build your own with the `e2b` Python package, next to a file `cobordum-daemon` made from the `cobordum-daemon-linux-amd64` download:

```python
from e2b import Template

Template.build(
    Template().from_debian_image("bookworm-slim")
    .copy("cobordum-daemon", "/usr/local/bin/cobordum-daemon", mode=0o755, user="root"),
    "cobordum-sandbox",
    cpu_count=2,
    memory_mb=2048,
)
```

The template sets the CPU and memory of the sandbox, so give the pool the same values.

**Docker on this computer:** the server can use the Docker socket. The image needs `cobordum-daemon`, which must start with the container. Build one next to a file `cobordum-daemon` made from the `cobordum-daemon-linux-arm64` or `cobordum-daemon-linux-amd64` download, whichever matches the computer:

```dockerfile
FROM debian:bookworm-slim
COPY cobordum-daemon /usr/local/bin/cobordum-daemon
RUN chmod 755 /usr/local/bin/cobordum-daemon && useradd --create-home agent
USER agent
WORKDIR /home/agent
ENTRYPOINT ["cobordum-daemon"]
```

```bash
docker build -t cobordum-sandbox:local .

# Colima: $HOME/.colima/default/docker.sock. Other installations: docker context ls
export COBORDUM_DOCKER_POOLS_ENABLED=1
export COBORDUM_DOCKER_SOCKET="$HOME/.colima/default/docker.sock"
cobordum serve --public-url http://host.docker.internal:8000
```

Create the pool with `"provider": "docker"`, `"default_machine_provider_options": {"image": "cobordum-sandbox:local"}` and no endpoint. The API still requires a `provider_auth_secret_id`. Any generic secret will do, because the socket does not use it. Cobordum does not pull images.

Containers reach the server at its public URL. Colima and Docker Desktop provide `host.docker.internal` for this. Docker Engine on Linux does not, so use an address of the host that the server listens on and containers can reach.

A Docker socket gives full control of its host, and everyone who may manage machine pools can run any image there. Set it only on a server whose organization administrators you trust. Containers get no host folders and no extra privileges, but they can reach the network, including services on the host.

**Other providers:** the image or template must start `cobordum-daemon` itself. Superserve documents that it sets the variables for commands and terminal sessions, and Novita offers E2B's API, so check with both that a process of the template can read them. Neither has been tested with a live account.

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
    "provider": "e2b",
    "default_machine_provider_options": {"template_id": "cobordum-sandbox"},
    "provider_auth_secret_id": "sec_..."
  }'

# 3. Create the pool and grant it to a project
curl -sS -X POST "${COBORDUM_URL}/api/v1/orgs/${COBORDUM_ORG}/machine-pools" \
  -H "Authorization: Bearer ${COBORDUM_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "e2b-prod-pool",
    "provider": "e2b",
    "default_machine_provider_options": {"template_id": "cobordum-sandbox"},
    "provider_auth_secret_id": "sec_...",
    "default_machine_cpu": 2,
    "default_machine_memory_mb": 2048,
    "max_machine_cpu": 4,
    "max_machine_memory_mb": 8192,
    "max_total_machines": 20,
    "max_total_cpu": 40,
    "max_total_memory_mb": 40960
  }'

curl -sS -X POST "${COBORDUM_URL}/api/v1/orgs/${COBORDUM_ORG}/projects/${COBORDUM_PROJECT}/machine-pool-grants" \
  -H "Authorization: Bearer ${COBORDUM_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"machine_pool_id":"mpo_...","max_total_machines":10}'
```

An HTTP 204 from `check-connection` confirms a successful provider health request. It does not create a sandbox. E2B and Novita accept `template_id`. Other adapters accept `image`. For Agent37 and Superserve it is the name of a template. A project or agent can override these options. Only the pool can set the provider endpoint. An E2B or Novita sandbox ends after one hour, whatever it is doing. Set `timeout_seconds` in the pool's `provider_config` to change this (60 to 86400; your plan sets the real maximum). Daytona builds the sandbox from `image`. Daytona rounds memory up to whole GB. Agent37 machines get the smallest of its sizes that fits: 2 CPUs with 4 GB, or 4 CPUs with 8, 16 or 32 GB. The template sets the size of a Superserve machine. Unsupported options, including startup scripts, fail validation.

The control plane reserves the requested CPU, memory and machine count before it contacts the provider. A request must fit both the pool and its project grant. A zero total blocks new reservations for that resource. Usage includes provisioning and pending deletion until cleanup succeeds. Resizing defaults leaves earlier charges unchanged. For older machines with unknown sizes, bounded CPU or memory admission stays closed until those machines are removed. Check the provider's actual machine size separately. For example, the E2B adapter records CPU and memory in metadata. Blaxel rejects CPU settings.

Disabling or withdrawing a pool grant revokes the generated access grants and daemon credentials, and queues machines for deletion. Provider cleanup can lag access withdrawal. A failed deletion remains visible as `delete_failed` and maintenance retries against the recorded provider resource ID. Remove the pool once cleanup completes. Existing clients can still send `max_machines` for the grant's `max_total_machines`.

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

**Launch and cleanup.** Each pool source requests one machine by default, unless `max_machines` is zero. Set `initial_num_machines: 0` for on-demand use. Launch records the requests with the agent and rejects impossible counts or a missing grant. Ordinary launches try up to eight allocations per source immediately. Maintenance processes the remainder, cron requests and requests waiting for capacity. Once fulfilled, a request stays complete even after a machine is deleted. A failed or interrupted provider attempt is never resubmitted automatically. `GET .../agents/{agentID}` lists failed attempts with their reason in `failed_machine_requests`. For Docker, maintenance removes a container whose creation was interrupted or never confirmed. For other providers, check the provider for an unreported resource if a worker fails during provisioning. A reservation whose worker stopped keeps its quota, and maintenance logs a warning with the machine name.

For new machines the idle timeout comes from the source, then the grant, then the pool. Use zero on a source or grant to disable the timer. A pool can leave it unset. An enabled timer requires at least five minutes. The timer measures time since provisioning or the latest process activity. Heartbeats alone do not keep machines busy. With `runtime_protection_enabled`, maintenance can also delete a previously connected machine after five minutes offline when the provider explicitly reports it running. Both paths skip queued, starting or running work.

**Process settings.** A process can set its own `cwd`. Otherwise it inherits the source directory, then machine defaults. Plain pool and grant variables plus source overrides reach the provider at startup. Never put secrets in these maps. Provider startup secret variables are unsupported. BYO `secret_env` and agent `secret_env_overlay` resolve project-accessible generic secrets with a `value` field for daemon process offers only. For those processes the control plane withholds stdout and stderr, including partial frames. Other processes retain normal output. Signed dual-sandbox commands reject inherited variables or a directory that changes the approved command.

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
| `migrate` Job | `cobordum migrate` | One-shot SQL migration. Sequence it separately on upgrades. |
| `api` Deployment | `cobordum api` | Stateless HTTP/SSE/WS/MCP control plane (`:8000` public + `:9090` internal `/metrics`, `/healthz`, `/readyz`). Scales horizontally behind Ingress or Gateway API. |
| `worker` Deployment | `cobordum worker` | Unified direct-mode execution worker (used in `base`, `local-kind`, and `gateway-api` overlays). |
| `llm-worker` Deployment | `cobordum llm-worker --sandbox-mode dual` | **Dual-Sandbox Zone A** (LLM reasoning only). Zero local exec, zero machine providers, zero outbound MCP/web adapters; mounts only `cobordum-llm-secrets`. |
| `exec-worker` Deployment | `cobordum exec-worker --sandbox-mode dual` | **Dual-Sandbox Zone B** (tool execution only). Zero LLM provider keys; verifies PQC `ExecutionGrant`s; mounts only `cobordum-exec-secrets`. |
| `maintenance` Deployment | `cobordum maintenance` | Renews a 30-second leadership lease in `maintenance_leases` on SQLite and PostgreSQL. The cycle report lists six of its 30 registered jobs under `jobs_observed_only`. These jobs count candidates without applying changes. |

> [!WARNING]
> **Split-Process Completeness:** Running `cobordum api` alone will **not** execute asynchronous agent turns or fire cron triggers. In split-workload deployments, you **must** also run:
> - `cobordum worker` (in `direct` mode), **or both** `cobordum llm-worker` **and** `cobordum exec-worker` together (in `dual` mode — running Zone A without Zone B causes Zone A to time out after 60 seconds waiting for Zone B to claim an execution grant), **AND**
> - `cobordum maintenance` (for cron triggers, lock reaping, webhook/OTel delivery, and cleanup jobs).

### Queue handoff and shutdown

All server roles store asynchronous agent inputs in SQL. A unified worker or a Zone A worker selects the next runnable input and takes the agent lease. When Zone B spawns a child or sends another agent a message, the input stays queued until a reasoning worker picks it up. A worker can discover the input by polling even if it missed the wake-up notification.

On SIGTERM or Ctrl-C, workers stop accepting new work and allow up to 25 seconds for current tasks. Follow-up inputs stay in the queue. The API ends event streams, waits for daemon session cleanup and allows up to 20 seconds for HTTP requests to finish. Maintenance allows up to 10 seconds for its active cycle. The all-in-one `serve` process drains these components concurrently with a 30-second overall limit. A drain timeout returns an error. If a tool was already claimed, check its [execution receipt](./design/security-and-dual-sandbox.md) before considering a retry. The external effect may have happened even if the worker exited before publishing the receipt.

### Upgrading an existing database

1. Back up the database and keep the installation's existing encryption and signing keys. Drain work and stop all older database writers, including `serve`, the API, every worker role, maintenance and local CLI sessions. Keep autoscaling or deployment controllers from restarting them during the migration.
2. Run `cobordum migrate` once with the new binary and the existing database configuration. Wait for success before starting any service. When using Kubernetes, run a separate migration Job for this release. Applying the whole overlay creates the Job and Deployments together and provides no ordering guarantee.
3. Start only the new versions. For existing root event streams that combined multiple agents with overlapping sequence numbers, [replay from zero once](./design/architecture.md#sse-replay-cratescobordum-httpsrcssers) and deduplicate by the event's JSON `id`. Thereafter, retain the SSE frame's `id` for the next reconnect.

### Built-In Kustomize Overlays

| Overlay Path | Included Resources & Behavior |
|---|---|
| `deploy/k8s/overlays/local-kind` | Base + in-cluster local Postgres (`postgres-local.yaml`) + dev Secret (`secret-local.yaml`); patches `COBORDUM_ALLOW_INSECURE_DEV_DEFAULTS="1"` and `COBORDUM_PUBLIC_URL="http://localhost:8000"`. |
| `deploy/k8s/overlays/gateway-api` | Base + `deploy/k8s/gateway-api` component (`HTTPRoute` with Kubernetes Gateway API). |
| `deploy/k8s/overlays/production` | Base + `deploy/k8s/dual-sandbox` (`cobordum-llm-worker` & `cobordum-exec-worker` Deployments + PDBs), sets `COBORDUM_SANDBOX_MODE="dual"`, and deletes the unified `cobordum-worker` Deployment and HPA. |

**Keep `local-kind` isolated.** Its database password, encryption keys and shared signing seed are public test fixtures. The seed lets local replicas agree on a single signer after restarts. Never reuse these values for real workloads. The local PostgreSQL volume is ephemeral.

The local overlay omits `ServiceMonitor`, `PodMonitor` and `PrometheusRule` so it can run on a stock kind cluster. Install the Prometheus Operator CRDs before applying the base, production or Gateway API manifests. In production, configure matching signing identities across replicas that must verify each other's grants, receipts or checkpoints. The sandbox network policies expect PostgreSQL pods in the same namespace labeled `cobordum.io/zone: control-plane`. Adapt the database egress rule for an external database.

```bash
# Deploy local kind cluster
kubectl apply -k deploy/k8s/overlays/local-kind

# Preview production Dual-Sandbox manifests
kubectl kustomize deploy/k8s/overlays/production
```

### Multi-Namespace Overlay Pattern (Staging + Production in One Cluster)

To deploy multiple isolated installations into separate namespaces in the same Kubernetes cluster, create environment overlays that set `namespace:` and override the Ingress host and `COBORDUM_PUBLIC_URL`, which must match, while sourcing distinct secrets via ExternalSecrets / SealedSecrets / Vault:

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
  - target:
      kind: Ingress
      name: cobordum
    patch: |-
      - op: replace
        path: /spec/rules/0/host
        value: agents-staging.example.com
      - op: replace
        path: /spec/tls/0/hosts/0
        value: agents-staging.example.com
```

Inject completely independent `cobordum-secrets`, `cobordum-llm-secrets`, and `cobordum-exec-secrets` into each namespace (see [`deploy/k8s/base/secret.example.yaml`](../deploy/k8s/base/secret.example.yaml) and [`deploy/k8s/dual-sandbox/secrets.example.yaml`](../deploy/k8s/dual-sandbox/secrets.example.yaml)). Note that [`deploy/k8s/dual-sandbox/secrets.example.yaml`](../deploy/k8s/dual-sandbox/secrets.example.yaml) configures `cobordum-llm-secrets` using `COBORDUM_LLM_SECRET_ENCRYPTION_KEYS` + `COBORDUM_LLM_SECRET_ENCRYPTION_ACTIVE_KEY_ID` (and optional `COBORDUM_LLM_PROVIDER_KEYS_JSON`), because Zone A (`cobordum-llm-worker`) ignores `COBORDUM_SECRET_ENCRYPTION_KEYS` and restricts decryption strictly to generic LLM provider secrets — ensuring Zone A never holds execution, skill, or OAuth key-encryption keys.

---

## Next Steps

- Compose multi-agent delivery pipelines in [Building Software Factories](./software-factories.md).
- Review Dual-Sandbox cryptographic boundaries in [Security & Dual-Sandbox Design](./design/security-and-dual-sandbox.md).
- Look up every CLI flag, env var, and API group in [CLI & API Reference](./cli-and-api-reference.md).
