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

Cargo declares Rust 1.94 as the minimum. With rustup, the repository selects the version in [rust-toolchain.toml](../rust-toolchain.toml). From a POSIX shell, build both binaries and put them on this shell's path.

```sh
git clone https://github.com/cobordum/cobordum.git
cd cobordum
cargo build --locked --release --bin cobordum --bin cobordum-daemon
export PATH="$PWD/target/release:$PATH"
```

Run the following command to verify the CLI. The examples below use files from the repository root.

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
| `--metrics-addr <ADDR>` | `COBORDUM_METRICS_ADDR` | `0.0.0.0:9090` for `serve` and `api`, otherwise off | Internal observability listener (`/metrics`, `/healthz`, `/readyz`) |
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

You can inspect the compiled JSON output (useful in CI) or force the manifest type with `--kind` (`auto`, `agent`, `swarm`, `eval`, or `factory`):

```sh
cobordum validate examples/agent-assistant.yaml --kind agent --json
```

See [`examples/agent-assistant.yaml`](../examples/agent-assistant.yaml) for the full manifest.

---

## 4. Run Your First Local Agent

`cobordum run` boots an embedded Cobordum runtime, provisions the referenced model provider and memory stores automatically, runs the agent turn, waits for any spawned subagents to settle, and prints the response.

Use `--ephemeral` for an in-memory SQLite database (`sqlite::memory:`) or omit it to persist state in `--database-url` (default `cobordum.db`). To try a [factory that pauses for review](./open-factory-spec.md#quickstart), use a persistent database and start at `--stage spec`.

For all local examples, use a shell with `COBORDUM_URL` unset. An exported server URL selects remote execution even when `COBORDUM_DATABASE_URL` points to a local file.

```sh
unset COBORDUM_URL
```

### Local Ollama (Default)

On first use, `cobordum run` takes the provider URL from `--provider-url`, then `OLLAMA_BASE_URL`, then `http://127.0.0.1:11434`. The default protocol is `ollama-native`. A saved provider keeps its registered URL when the environment changes. Passing `--provider-url` updates that provider for other runs in the same database and can [block a pending factory resume](./open-factory-spec.md#keeping-the-provider-destination-stable). Use separate provider names or databases for different endpoints.

Set `model.context_window_tokens` in your YAML to the window you want. Cobordum sends it to Ollama as `num_ctx`. Without it, Ollama chooses a window by the available GPU memory, which can be as small as 4,096 tokens, and drops the oldest messages without an error when a conversation is longer.

Pull the model specified in `model.name` in your YAML first.

```sh
# Pull the model referenced in examples/agent-assistant.yaml (or swap model.name to one you already have)
ollama pull inkling-2-mini:latest

cobordum run examples/agent-assistant.yaml \
  -m "What is the current UTC date and weekday?" \
  --ephemeral
```

### OpenAI (Chat Completions or Responses API)

Export `OPENAI_API_KEY` and select an OpenAI model (such as `gpt-4o-mini`) in a temporary copy.

```sh
agent_file="$(mktemp -d)/agent-openai.yaml"
sed 's/inkling-2-mini:latest/gpt-4o-mini/' examples/agent-assistant.yaml > "$agent_file"

cobordum run "$agent_file" \
  -m "What is the current UTC date and weekday?" \
  --provider-url https://api.openai.com/v1 \
  --api-format openai-chat-completions \
  --api-key-env OPENAI_API_KEY \
  --ephemeral
```

For the OpenAI Responses API, pass `--api-format openai-responses`.

### Anthropic Messages API

Export `ANTHROPIC_API_KEY` and select a Claude model that your account can use in a temporary copy.

```sh
agent_file="$(mktemp -d)/agent-anthropic.yaml"
sed 's/inkling-2-mini:latest/claude-sonnet-5-6/' examples/agent-assistant.yaml > "$agent_file"

cobordum run "$agent_file" \
  -m "What is the current UTC date and weekday?" \
  --provider-url https://api.anthropic.com/v1 \
  --api-format anthropic-messages \
  --api-key-env ANTHROPIC_API_KEY \
  --ephemeral
```

When `--api-format anthropic-messages` is used with `--api-key-env`, Cobordum automatically configures `api_key_header` authentication (`x-api-key`) instead of `bearer_token`.

With `openai-chat-completions`, an output token limit is sent as `max_completion_tokens` to `api.openai.com` and `*.openai.azure.com`, and as `max_tokens` to every other server. If a proxy forwards to an OpenAI reasoning model that rejects `max_tokens`, use `openai-responses` for it.

### OpenRouter & Amazon Bedrock

- **OpenRouter (CLI or HTTP API)**: Swap `model.name` to an OpenRouter model ID, then use `--provider-url https://openrouter.ai/api/v1`, `--api-format openai-chat-completions`, and `--api-key-env OPENROUTER_API_KEY`. When registering via HTTP API (`POST /api/v1/orgs/{orgID}/model-provider-configs`), you can also set `"api_variant": "openrouter"`. Discovery lists the models that the key can use, so an invalid key shows up there. Usage reports include the cost that OpenRouter reports, and count it for models without their own `pricing`. A budget still needs `pricing`, because it is checked before the call.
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

The container calls Ollama on the Docker host at `http://host.docker.internal:11434`. With Docker Engine on Linux, start Ollama with `OLLAMA_HOST=0.0.0.0`, or it accepts only loopback connections. For another plain HTTP endpoint, set `OLLAMA_BASE_URL` and allow it in [`COBORDUM_PRIVATE_ENDPOINT_CIDRS`](./cli-and-api-reference.md). Do the same if your Docker host has an address outside the ranges in `compose.yaml`.

---

## 6. Bootstrap a Server via HTTP API

The walkthrough uses `curl` and `jq` to create a user account, mint a Personal Access Token (`cobordum_pat_v1_...`), create an organization with its default project, register a model provider, and run an agent.

### Step 1: Sign Up and Verify Email

With an email webhook, use the verification link delivered to the signup address. The default console email adapter redacts verification tokens. For a disposable local installation without an email webhook, stop any previous server on these ports and start the following process in a private terminal.

```sh
COBORDUM_LOG_EMAIL_BODIES=1 cobordum serve \
  --listen-addr 127.0.0.1:8000 --metrics-addr 127.0.0.1:9090
```

This opt-in logs full verification and reset links. Keep it off in shared environments. Run the following requests in a second terminal and use the token after `verify-email#token=` in the link.

```sh
# Request signup, then read the verification link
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

Choose one provider and keep the same shell for Step 5. The provider URL must be reachable from the server.

**Ollama on the server host.** Use this example when Cobordum and Ollama run directly on the same host. For a container, set `base_url` to the Ollama address reachable from the container.

```sh
agent_file=examples/agent-assistant.yaml
curl -fsS -X POST "$COBORDUM_URL/api/v1/orgs/$COBORDUM_ORG/model-provider-configs" \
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

**OpenAI.** Export `OPENAI_API_KEY` in this shell. Store the key as an organization-owned secret and register the provider with its ID. The example creates a temporary manifest with both `model.provider_config` and `model.name` set for OpenAI. Choose a model available to your account.

```sh
SEC_ID=$(
  jq -nc '{
    name: "openai-prod-key",
    owner: {kind: "org"},
    material: {kind: "generic", value: env.OPENAI_API_KEY}
  }' |
  curl -fsS "$COBORDUM_URL/api/v1/orgs/$COBORDUM_ORG/secrets" \
    -H "Authorization: Bearer $COBORDUM_TOKEN" \
    -H "Content-Type: application/json" --data-binary @- |
  jq -er '.id'
)

curl -fsS -X POST "$COBORDUM_URL/api/v1/orgs/$COBORDUM_ORG/model-provider-configs" \
  -H "Authorization: Bearer $COBORDUM_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "openai",
    "api_format": "openai-chat-completions",
    "api_variant": "default",
    "base_url": "https://api.openai.com/v1",
    "auth_kind": "bearer_token",
    "credential_secret_id": "'"${SEC_ID:?Secret creation failed}"'"
  }' | jq .

agent_file="$(mktemp -d)/agent-openai.yaml"
sed -e 's/provider_config: local-ollama/provider_config: openai/' \
    -e 's/inkling-2-mini:latest/gpt-4o-mini/' \
    examples/agent-assistant.yaml > "$agent_file"
```

### Step 5: Run the CLI Against Your Server (Remote Mode)

With `COBORDUM_URL`, `COBORDUM_TOKEN`, `COBORDUM_ORG`, and `COBORDUM_PROJECT` exported (or passed via `--url`, `--token`, `--org`, `--project`), run the manifest selected in Step 4 against the server.

```sh
cobordum run "$agent_file" \
  -m "What is the current UTC date and weekday?"
```

Remote mode also applies to `swarm run`, `eval run` and `factory run|list|status|resume|benchmark|trigger`. The server manages providers, memory stores and execution sandboxes. Omit local-only flags (`--ephemeral`, `--allow-local-exec`, `--provider-url`, `--api-format`, `--api-key-env`, `--memory-store`). Keep this shell's server URL for the public key download below. Run `unset COBORDUM_URL` when returning to embedded execution.

---

## 7. Verify the Tamper-Evident Audit Ledger

The ledger uses a SHA3-256 chain and signed checkpoints. `audit-verify` reads an existing database directly and never runs migrations. Set `COBORDUM_DATABASE_URL` or `--database-url` to select it. `COBORDUM_URL` only selects the HTTP server for the public key download.

For a signed checkpoint, provide the matching public key file or signing seed. Development servers without a configured seed all sign with the same built-in key, which proves nothing to others. Earlier versions made a new key at every start. If such a development database now fails verification, run `DELETE FROM audit_checkpoints` on it once. Never do this on a production database.

```sh
# Existing local SQLite database without a signed checkpoint
cobordum audit-verify

# Offline read-only verification against a production database using exported public keys
curl -fsS "$COBORDUM_URL/api/v1/pqc/public-keys" > pqc-public-keys.json
cobordum audit-verify --database-url "${COBORDUM_DATABASE_URL:?Set the database URL of the installation being checked}" \
  --pqc-public-key-file pqc-public-keys.json
```

---

## Next Steps

- [Creating & Running Agents](./agents.md) — Agent YAML v1 reference, all 33 built-in tools, human approvals, custom tools, MCP servers, memory stores, skills, subagents, SSE streaming, budgets, cron triggers, and webhooks.
- [Multi-Agent Swarms](./swarms.md) — Orchestrate cooperating agents with DAG dependencies, peer messaging, modular `config_file` manifests, and Dual-Sandbox isolation.
- [Evals & Self-Recursive Learning](./evals-and-learning.md) — Gate agent changes with deterministic/rubric eval suites and bounded self-recursive learning cycles.
- [Multiple Installations, Tenants & Machines](./multi-installation.md) — Multi-org RBAC, remote `cobordum-daemon` hosts, sandbox machine pool providers, and Kubernetes overlays.
- [Building Software Factories](./software-factories.md) — End-to-end automated delivery pipelines combining swarms, GitHub/Slack/Discord integrations, cron triggers, and eval gates.
- [CLI & API Reference](./cli-and-api-reference.md) — Complete flag, environment variable, HTTP route, `/mcp`, and `/metrics` reference.
