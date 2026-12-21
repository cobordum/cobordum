[Documentation Index](./README.md)

# Getting Started with Cobordum

Cobordum runs declarative AI agents, multi-agent swarms, and behavior evaluations from a **single Rust binary**. Locally, it uses embedded SQLite with zero external infrastructure; in Docker Compose or Kubernetes, **PostgreSQL is the only stateful dependency**.

This guide walks you through installing Cobordum, connecting a model provider, running your first local agent, starting a persistent server, and driving the server over HTTP or the CLI's remote mode.

---

## 1. Install Cobordum

### Option A: Prebuilt Binaries

Download `cobordum` (control plane + developer CLI) and optionally `cobordum-daemon` (remote machine execution agent) for Linux, macOS, or Windows from [GitHub Releases](https://github.com/cobordum/cobordum/releases), verify the `.sha256` checksum, and place the binaries on your `PATH`.

### Option B: Container Image (Multi-Arch Distroless)

```sh
docker pull ghcr.io/cobordum/cobordum:latest   # latest release (linux/amd64 + linux/arm64)
docker pull ghcr.io/cobordum/cobordum:edge     # latest verified main build
```

The container exposes port `8000` (API, SSE, Daemon WebSocket, `/mcp`) and port `9090` (isolated Prometheus `/metrics`, `/healthz`, `/readyz`), and defaults to `CMD ["serve"]`.

### Option C: Build from Source

Requires Rust 1.88+ (see `rust-toolchain.toml`):

```sh
git clone https://github.com/cobordum/cobordum.git
cd cobordum
cargo build --release --bin cobordum --bin cobordum-daemon
# Binaries: ./target/release/cobordum and ./target/release/cobordum-daemon
```

Verify the installation:

```sh
cobordum --help
```

---

## 2. Global CLI Flags

Every `cobordum` subcommand accepts these global flags (and their environment variable equivalents):

| Flag | Environment Variable | Default | Purpose |
|---|---|---|---|
| `--database-url <URL>` | `COBORDUM_DATABASE_URL` | `sqlite://cobordum.db?mode=rwc` | SQLite file/memory URL or `postgres://...` DSN |
| `--listen-addr <ADDR>` | `COBORDUM_LISTEN_ADDR` | `0.0.0.0:8000` | Public HTTP listener (API, SSE, Daemon WS, `/mcp`) |
| `--metrics-addr <ADDR>` | `COBORDUM_METRICS_ADDR` | `0.0.0.0:9090` | Internal observability listener (`/metrics`, `/healthz`, `/readyz`) |
| `--public-url <URL>` | `COBORDUM_PUBLIC_URL` | `http://localhost:8000` | Public origin URL used in OAuth/OIDC/CORS metadata |
| `--sandbox-mode <MODE>` | `COBORDUM_SANDBOX_MODE` | *(manifest/direct)* | Override isolation mode: `direct` or `dual` (upgrade-only for swarms) |
| `--log-json` | `COBORDUM_LOG_JSON` | `false` | Emit structured JSON logs instead of pretty terminal output |
| `--log-level <LEVEL>` | `COBORDUM_LOG_LEVEL` | `info` | Tracing filter (`error`, `warn`, `info`, `debug`, `trace`) |

---

## 3. Validate an Agent Manifest Offline

Before calling any model provider, validate and compile an Agent YAML manifest offline using `cobordum validate`. This checks strict v1 schema compliance (`additionalProperties: false`), injects implicit built-in tools, and prints the deterministic SHA-256 effective definition hash:

```sh
cobordum validate examples/agent-assistant.yaml
```

You can inspect the compiled JSON output (useful in CI) or force the manifest type with `--kind` (`auto`, `agent`, or `swarm`):

```sh
cobordum validate examples/agent-assistant.yaml --kind agent --json
```

See [`examples/agent-assistant.yaml`](../examples/agent-assistant.yaml) for the full manifest.

---

## 4. Run Your First Local Agent

`cobordum run` boots an embedded Cobordum runtime, provisions the referenced model provider and memory stores automatically, runs the agent turn, waits for any spawned subagents to settle, and prints the response.

Use `--ephemeral` for an in-memory SQLite database (`sqlite::memory:`) that leaves no files behind, or omit `--ephemeral` to persist state in `--database-url` (default `cobordum.db`).

### Local Ollama (Default)

By default, `cobordum run` connects to `OLLAMA_BASE_URL` (or `http://127.0.0.1:11434`) using the `ollama-native` protocol. Make sure the model specified in `model.name` in your YAML is pulled in Ollama first:

```sh
# Pull the model referenced in examples/agent-assistant.yaml (or swap model.name to one you already have)
ollama pull inkling-2-mini:latest

cobordum run examples/agent-assistant.yaml \
  -m "What is the current UTC date and weekday?" \
  --ephemeral
```

### OpenAI (Chat Completions or Responses API)

Because `examples/agent-assistant.yaml` targets `inkling-2-mini:latest`, swap `model.name` to an OpenAI model (such as `gpt-4o-mini`) before running:

```sh
export OPENAI_API_KEY="sk-..."
sed 's/inkling-2-mini:latest/gpt-4o-mini/' examples/agent-assistant.yaml > /tmp/agent-openai.yaml

cobordum run /tmp/agent-openai.yaml \
  -m "What is the current UTC date and weekday?" \
  --provider-url https://api.openai.com/v1 \
  --api-format openai-chat-completions \
  --api-key-env OPENAI_API_KEY \
  --ephemeral
```

For the OpenAI Responses API, pass `--api-format openai-responses`.

### Anthropic Messages API

Swap `model.name` to a Claude model (such as `claude-sonnet-4-20250514`):

```sh
export ANTHROPIC_API_KEY="sk-ant-..."
sed 's/inkling-2-mini:latest/claude-sonnet-4-20250514/' examples/agent-assistant.yaml > /tmp/agent-anthropic.yaml

cobordum run /tmp/agent-anthropic.yaml \
  -m "What is the current UTC date and weekday?" \
  --provider-url https://api.anthropic.com/v1 \
  --api-format anthropic-messages \
  --api-key-env ANTHROPIC_API_KEY \
  --ephemeral
```

When `--api-format anthropic-messages` is used with `--api-key-env`, Cobordum automatically configures `api_key_header` authentication (`x-api-key`) instead of `bearer_token`.

### OpenRouter & Amazon Bedrock

- **OpenRouter (CLI or HTTP API)**: Swap `model.name` to an OpenRouter model ID, then use `--provider-url https://openrouter.ai/api/v1`, `--api-format openai-chat-completions`, and `--api-key-env OPENROUTER_API_KEY`. When registering via HTTP API (`POST /api/v1/orgs/{orgID}/model-provider-configs`), you can also set `"api_variant": "openrouter"`.
- **Amazon Bedrock (HTTP API)**: `api_variant: "bedrock"` is accepted by `POST /api/v1/orgs/{orgID}/model-provider-configs` and sends standard Bearer or `x-api-key` headers (suitable for Bedrock API-key endpoints or OpenAI-/Anthropic-compatible Bedrock gateways); native AWS SigV4 request signing is not performed by the provider adapter.

### Useful Local Run Flags

| Flag | Purpose |
|---|---|
| `-m, --message <TEXT>` | Required initial prompt sent to the agent |
| `--name <NAME>` | Friendly display name for the launched agent instance |
| `--memory-store <NAME>` | Pre-create additional project memory stores (repeatable) |
| `--allow-local-exec` | Enable local worker-host `run_command` execution (equivalent to `COBORDUM_ALLOW_LOCAL_HOST_EXEC=1`; disabled by default — see [Multiple Installations, Tenants & Machines](./multi-installation.md) for `cobordum-daemon` and machine pool details) |
| `--sandbox-mode dual` | Enforce Dual-Sandbox Contract Broker isolation locally |
| `--ephemeral` | Use an in-memory SQLite database instead of `--database-url` |
| `--json` | Output structured JSON (`agent`, `turn_summary`, `subagents`) |

---

## 5. Start a Persistent Server

### Zero-Dependency Single Binary (SQLite)

```sh
cobordum serve
```

This runs schema migrations, the HTTP API, SSE event streaming, Daemon WebSockets, `/mcp`, the background worker loop, and the maintenance scheduler in one process:

- Public API, SSE, Daemon WS, `/mcp`: `http://localhost:8000`
- Live OpenAPI 3.1.2 spec: `http://localhost:8000/api/openapi.yaml`
- Health / readiness probes: `http://localhost:8000/healthz` and `http://localhost:8000/readyz`
- Isolated observability port: `http://localhost:9090/metrics`, `http://localhost:9090/healthz`, `http://localhost:9090/readyz`

### Docker Compose (PostgreSQL 17)

The repository includes a minimal-infrastructure [`compose.yaml`](../compose.yaml) with PostgreSQL 17 and the distroless `cobordum` container (no Redis, no S3, no Nginx):

```sh
docker compose up
```

PostgreSQL is published on `127.0.0.1:55432` and Cobordum listens on `127.0.0.1:8000` (API) and `127.0.0.1:9090` (metrics).

---

## 6. Bootstrap a Server via HTTP API

The walkthrough below creates a user account, mints a Personal Access Token (`cobordum_pat_v1_...`), creates an organization with its default project, registers a model provider, and runs an agent.

### Step 1: Sign Up and Verify Email

In local dev mode (`cobordum serve` without `COBORDUM_EMAIL_WEBHOOK_URL`), Cobordum logs the signup verification link and token directly to server stdout/logs by default:

```sh
# 1. Request signup (check server stdout for the verification token)
curl -sS -X POST http://localhost:8000/api/auth/signup \
  -H "Content-Type: application/json" \
  -d '{"email":"admin@example.com"}'

# 2. Verify email, set password, and capture session cookie + CSRF token
VERIFY_RESP=$(curl -sS -c /tmp/cobordum.cookies -X POST http://localhost:8000/api/auth/email/verify \
  -H "Content-Type: application/json" \
  -d '{
    "token": "<TOKEN_FROM_SERVER_LOGS>",
    "password": "ChangeMe-StrongPassword-123!",
    "display_name": "Admin"
  }')
CSRF=$(echo "$VERIFY_RESP" | jq -r '.csrf_token')
```

> **Note:** Returning users sign in with `POST /api/auth/login` (`{"email": "...", "password": "..."}`), which sets the same `cobordum_session` (or `__Host-cobordum_session` over HTTPS) cookie and returns `csrf_token`. Every mutating cookie-authenticated request requires the `X-Cobordum-CSRF` header.

### Step 2: Mint a Personal Access Token (PAT)

Use the cookie + `X-Cobordum-CSRF` header to mint a Bearer token for CLI and automation workflows:

```sh
PAT_RESP=$(curl -sS -b /tmp/cobordum.cookies -X POST http://localhost:8000/api/v1/personal-access-tokens \
  -H "Content-Type: application/json" \
  -H "X-Cobordum-CSRF: $CSRF" \
  -d '{"name":"dev-cli"}')

export COBORDUM_TOKEN=$(echo "$PAT_RESP" | jq -r '.token')
# Format: cobordum_pat_v1_<43-char-secret>_<6-char-checksum>
```

### Step 3: Create an Organization (and Default Project)

```sh
ORG_RESP=$(curl -sS -X POST http://localhost:8000/api/v1/orgs \
  -H "Authorization: Bearer $COBORDUM_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"acme-engineering"}')

export COBORDUM_ORG=$(echo "$ORG_RESP" | jq -r '.organization.id')
export COBORDUM_PROJECT=$(echo "$ORG_RESP" | jq -r '.default_project.id')
export COBORDUM_URL="http://localhost:8000"
```

### Step 4: Register a Model Provider Config

For local Ollama (no API key needed):

```sh
curl -sS -X POST "$COBORDUM_URL/api/v1/orgs/$COBORDUM_ORG/model-provider-configs" \
  -H "Authorization: Bearer $COBORDUM_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "local-ollama",
    "api_format": "ollama-native",
    "api_variant": "default",
    "base_url": "http://127.0.0.1:11434",
    "auth_kind": "none"
  }' | jq .
```

For an authenticated cloud provider (OpenAI / Anthropic / OpenRouter), first store the API key as an org-owned encrypted secret, then reference its `id` in `credential_secret_id`:

```sh
# 1. Store encrypted secret (AES-256-GCM envelope encryption)
SEC_ID=$(curl -sS -X POST "$COBORDUM_URL/api/v1/orgs/$COBORDUM_ORG/secrets" \
  -H "Authorization: Bearer $COBORDUM_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "openai-prod-key",
    "kind": "generic",
    "owner_kind": "org",
    "payload": {"value": "'"$OPENAI_API_KEY"'"}
  }' | jq -r '.secret.id')

# 2. Register model provider config
# HTTP API auth_kind values: "none" | "bearer_token" | "api_key_header"
curl -sS -X POST "$COBORDUM_URL/api/v1/orgs/$COBORDUM_ORG/model-provider-configs" \
  -H "Authorization: Bearer $COBORDUM_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "openai",
    "api_format": "openai-chat-completions",
    "api_variant": "default",
    "base_url": "https://api.openai.com/v1",
    "auth_kind": "bearer_token",
    "credential_secret_id": "'"$SEC_ID"'"
  }' | jq .
```

### Step 5: Run the CLI Against Your Server (Remote Mode)

With `COBORDUM_URL`, `COBORDUM_TOKEN`, `COBORDUM_ORG`, and `COBORDUM_PROJECT` exported (or passed via `--url`, `--token`, `--org`, `--project`), `cobordum run`, `cobordum swarm run`, and `cobordum eval run` execute remotely against the server:

```sh
cobordum run examples/agent-assistant.yaml \
  -m "What is the current UTC date and weekday?"
```

> **Important:** When `--url` (or `COBORDUM_URL`) is set, local-only flags (`--ephemeral`, `--allow-local-exec`, `--provider-url`, `--api-format`, `--api-key-env`, `--memory-store`) are strictly rejected. Providers, memory stores, and execution sandboxes are managed by the remote server.

---

## 7. Verify the Tamper-Evident Audit Ledger

Every security-relevant action (auth, RBAC, secrets, tool approvals, swarm runs, evals, learning generations) is chained with SHA3-256 and signed with hybrid post-quantum signatures (`Ed25519+ML-DSA-65`). Verify the ledger at any time:

```sh
# Local SQLite database
cobordum audit-verify

# Offline read-only verification against a production database using exported public keys
curl -sS "$COBORDUM_URL/api/v1/pqc/public-keys" > /tmp/pqc-public-keys.json
cobordum audit-verify --pqc-public-key-file /tmp/pqc-public-keys.json
```

---

## Next Steps

- [Creating & Running Agents](./agents.md) — Agent YAML v1 reference, all 33 built-in tools, human approvals, custom tools, MCP servers, memory stores, skills, subagents, SSE streaming, budgets, cron triggers, and webhooks.
- [Multi-Agent Swarms](./swarms.md) — Orchestrate cooperating agents with DAG dependencies, peer messaging, modular `config_file` manifests, and Dual-Sandbox isolation.
- [Evals & Self-Recursive Learning](./evals-and-learning.md) — Gate agent changes with deterministic/rubric eval suites and bounded self-recursive learning cycles.
- [Multiple Installations, Tenants & Machines](./multi-installation.md) — Multi-org RBAC, remote `cobordum-daemon` hosts, 14 sandbox machine pool providers, and Kubernetes overlays.
- [Building Software Factories](./software-factories.md) — End-to-end automated delivery pipelines combining swarms, GitHub/Slack/Discord integrations, cron triggers, and eval gates.
- [CLI & API Reference](./cli-and-api-reference.md) — Complete flag, environment variable, HTTP route, `/mcp`, and `/metrics` reference.
