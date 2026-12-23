# CLI & API Reference

> [Documentation Index](./README.md) · [Getting Started](./getting-started.md) · [Creating & Running Agents](./agents.md) · [Multi-Agent Swarms](./swarms.md) · [Multiple Installations & Machines](./multi-installation.md) · [Building Software Factories](./software-factories.md) · [Evals & Self-Recursive Learning](./evals-and-learning.md)

Authoritative quick reference for the `cobordum` CLI (13 subcommands), the `cobordum-daemon` machine daemon (7 subcommands), environment variables, bearer token and session authentication, HTTP API route groups (231 OpenAPI operations + extension endpoints), SSE streaming, the `/mcp` JSON-RPC 2.0 server (75 tools), and internal observability on `:9090`.

> **Complete machine-readable OpenAPI 3.1.2 contract:** [`api/openapi/openapi.yaml`](../api/openapi/openapi.yaml) (also served live at `GET /api/openapi.yaml`).

---

## 1. `cobordum` CLI

### Global Flags

All flags below apply globally to every `cobordum` subcommand:

| Flag | Environment Variable | Default | Description |
|---|---|---|---|
| `--database-url <URL>` | `COBORDUM_DATABASE_URL` | `sqlite://cobordum.db?mode=rwc` | SQLite file/memory URL (`sqlite://...`, `sqlite::memory:`) or PostgreSQL URL (`postgres://...`). |
| `--listen-addr <ADDR>` | `COBORDUM_LISTEN_ADDR` | `0.0.0.0:8000` | Public HTTP listener (REST API, SSE, Daemon WS, `/mcp`, OAuth/OIDC). |
| `--metrics-addr <ADDR>` | `COBORDUM_METRICS_ADDR` | `0.0.0.0:9090` for `serve` and `api`, otherwise off | Dedicated internal observability listener (`/metrics`, `/healthz`, `/readyz`). Workers and `maintenance` open it only when this is set. |
| `--public-url <URL>` | `COBORDUM_PUBLIC_URL` | `http://localhost:8000` | Public origin URL used for CORS, OIDC discovery, OAuth redirects, and daemon install script. |
| `--sandbox-mode <MODE>` | `COBORDUM_SANDBOX_MODE` | *(omitted)* | `direct` or `dual` (Dual-Sandbox Contract Broker). When omitted, standalone runs default to `direct` and swarms preserve their declared `sandbox_mode` (upgrade-only). |
| `--log-json` | `COBORDUM_LOG_JSON` | `false` | Emit structured JSON logs instead of pretty terminal output. |
| `--log-level <LEVEL>` | `COBORDUM_LOG_LEVEL` | `info` | Tracing filter level (e.g., `debug`, `info`, `warn`, `error`). |

### Remote Server Flags (for `run`, `swarm run`, `eval run`, `factory run|list|status|resume|benchmark|trigger`)

When `--url` (or `COBORDUM_URL`) is omitted, `cobordum run`, `cobordum swarm run`, `cobordum eval run`, and `cobordum factory run|list|status|resume|benchmark|trigger` execute locally. When `--url` is provided, `--token`, `--org`, and `--project` are all required:

| Flag | Environment Variable | Description |
|---|---|---|
| `--url <URL>` | `COBORDUM_URL` | Remote Cobordum server base URL (e.g., `https://agents.example.com`). |
| `--token <TOKEN>` | `COBORDUM_TOKEN` | Bearer token (`cobordum_pat_v1_...` or `cobordum_org_v1_...`). |
| `--org <ORG_ID>` | `COBORDUM_ORG` | Target organization ID (`org_...`). |
| `--project <PROJECT_ID>` | `COBORDUM_PROJECT` | Target project ID (`proj_...`). |

### All 13 `cobordum` Subcommands

| # | Subcommand | Synopsis & Key Flags | Purpose |
|---|---|---|---|
| 1 | `serve` | `cobordum serve` | Zero-dependency all-in-one server: runs migrations + API + unified Worker + Maintenance in a single binary (dev defaults enabled unless `COBORDUM_ALLOW_INSECURE_DEV_DEFAULTS=0`). |
| 2 | `api` | `cobordum api` | Stateless horizontally scalable Kubernetes API pod (`:8000` public + `:9090` internal observability). |
| 3 | `worker` | `cobordum worker` | Stateless horizontally scalable unified worker pod (`direct` or `dual` mode). |
| 4 | `llm-worker` | `cobordum llm-worker` | Dual-Sandbox **Zone A** (LLM reasoning only; forces `dual_sandbox`, strips exec/skill/OAuth KEKs and tool adapters). |
| 5 | `exec-worker` | `cobordum exec-worker` | Dual-Sandbox **Zone B** (tool execution only; forces `dual_sandbox`, strips LLM provider access, verifies PQC `ExecutionGrant`s). |
| 6 | `maintenance` | `cobordum maintenance [--interval-secs 5]` | Leader-elected maintenance loop with a renewable 30-second SQL lease. Of 30 registered jobs, 24 run and six report candidate counts only. Set the interval with `COBORDUM_MAINTENANCE_INTERVAL_SECS`. The report's `audit_verification_scope` says whether the cycle verified the `full` audit chain or only the entries `since_checkpoint`. |
| 7 | `migrate` | `cobordum migrate` | One-shot idempotent SQL schema migration job, then exits `0`. |
| 8 | `audit-verify` | `cobordum audit-verify [--pqc-public-key-file <PATH>]` | Verifies the SHA3-256 tamper-evident audit chain and `Ed25519+ML-DSA-65` checkpoints, printing JSON evidence. Supports read-only verification via `--pqc-public-key-file` (`COBORDUM_PQC_PUBLIC_KEY_FILE`) without holding the signing seed. |
| 9 | `validate` | `cobordum validate <FILE_OR_DIR> [--kind auto\|agent\|swarm\|eval\|factory] [--json]` | Validates an agent, swarm, evaluation suite, or Open Factory (`factory.yaml`) manifest offline. |
| 10 | `run` | `cobordum run <AGENT_YAML> -m <MESSAGE> [--name <NAME>] [--provider-url <URL>] [--api-format <FMT>] [--api-key-env <VAR>] [--memory-store <NAME>]... [--allow-local-exec] [--ephemeral] [--json] [REMOTE FLAGS]` | Runs a single declarative agent YAML locally or remotely. `--api-format` accepts `ollama-native`, `openai-chat-completions`, `openai-responses`, `anthropic-messages`. |
| 11 | `swarm` | `cobordum swarm validate <SWARM_YAML> [--json]`<br>`cobordum swarm run <SWARM_YAML> [-m <MESSAGE>] [--allow-local-exec] [--ephemeral] [--json] [REMOTE FLAGS]` | Validates or executes a declarative multi-agent swarm manifest (resolving `config_file:` references automatically). |
| 12 | `eval` | `cobordum eval run <AGENT_YAML> --suite <SUITE_YAML> [--provider-url <URL>] [--api-format <FMT>] [--api-key-env <VAR>] [--allow-local-exec] [--ephemeral] [--json] [REMOTE FLAGS]` | Runs a YAML behavior evaluation suite against an agent YAML locally or remotely. |
| 13 | `factory` | `cobordum factory validate <DIR> [--import <ALIAS>=<DIR>]... [--json]`<br>`cobordum factory run <DIR> [-m <MSG>] [--stage <NAME>] [--automation <NAME>] [--worker <NAME>] [--gate-answer <STAGE:GATE=VAL>]... [--run-scorers] [--max-transitions <N>] [--import <ALIAS>=<DIR>]... [--provider-url <URL>] [--api-format <FMT>] [--api-key-env <VAR>] [--allow-local-exec] [--ephemeral] [--json] [REMOTE FLAGS]`<br>`cobordum factory list [--status <PHASE>] [--limit N] [--cursor <TOKEN>] [--json] [REMOTE FLAGS]`<br>`cobordum factory status <RUN_ID> [--json] [REMOTE FLAGS]`<br>`cobordum factory worker <RUN_ID> [ACTION [--allow-local-exec]] [--json]` (local only)<br>`cobordum factory resume <RUN_ID> (--interaction <ID> --answer <VALUE> \| --after-tool <ID>) [--allow-local-exec] [--json] [REMOTE FLAGS]`<br>`cobordum factory benchmark <DIR> --suite <SLUG> [--gate-answer <KEY=VALUE>]... [--max-transitions <N>] [--import <ALIAS>=<DIR>]... [--provider-url <URL>] [--api-format <FMT>] [--api-key-env <VAR>] [--allow-local-exec] [--ephemeral] [--json] [REMOTE FLAGS]`<br>`cobordum factory trigger <DIR> --provider <PROV> --event <EVT> [--gate-answer <KEY=VALUE>]... [--run-scorers] [--max-transitions <N>] [--payload <JSON>] [--webhook <NAME>] [--signature <SIG>] [--auth-token <TOK>] [--webhook-secret-env <VAR>] [--import <ALIAS>=<DIR>]... [--provider-url <URL>] [--api-format <FMT>] [--api-key-env <VAR>] [--allow-local-exec] [--ephemeral] [--json] [REMOTE FLAGS]` | Validates, runs, lists, inspects, resumes, benchmarks, or triggers Open Factory Spec (OFS v0.2.0) directories locally or remotely (see [Open Factory Spec](./open-factory-spec.md)). |

> **No `cobordum learn` CLI subcommand:** Self-recursive learning cycles are triggered exclusively through the HTTP API (`POST /api/v1/orgs/{orgID}/projects/{projectID}/learning-cycles`). See [Evals & Self-Recursive Learning](./evals-and-learning.md).

### Reading CLI results

- `run --json` returns `agent`, `turn_summary` and `subagents`. The CLI waits up to 120 seconds after launch for descendants to settle. Remote runs read child pages, check for queued work and use the latest turn's activity and stop reason. A paused or failed child cannot substitute an earlier answer. If this check fails, the CLI exits with an error and identifies the launched agent. Check it before retrying. Remote work may still be running.
- `swarm run` reports `completed`, `paused` or `incomplete`. A pause needs interaction. An incomplete result exits with status 1 and still emits the report. Older servers can omit the outcome.
- [`factory worker`](./open-factory-spec.md#local-worker-controls) inspects a local worker and accepts one question answer, permission decision, custom result, expired tool ID (`--expire-tool`) or queued response ID at a time. Resuming the factory is a separate step.
- `audit-verify`, local `factory list` and local `factory status` open the specified existing database read-only and skip migrations. Local `factory resume` and worker answers also require an existing database. Keep the same database URL and encryption keys after a restart.
- A later `--provider-url` can change a shared provider. Restore the [original provider destination](./open-factory-spec.md#keeping-the-provider-destination-stable) before answering an older run. Credential rotation at the same destination remains supported.
- For one-shot commands, setting `RUST_LOG` sends diagnostics to stderr so stdout remains usable in pipelines.

### Server & Runtime Environment Variables

| Variable | Required in Prod? | Purpose |
|---|---|---|
| `COBORDUM_ALLOW_INSECURE_DEV_DEFAULTS` | Set `0` in prod | Accepts `1` or `true` to enable and `0` or `false` to disable. An invalid value stops startup. Defaults to enabled for `serve` and local CLI development runs, disabled for dedicated API, worker, maintenance and audit verification roles. |
| `COBORDUM_PQC_SIGNING_SEED_B64` | Yes (`dev=0`) | Base64-encoded 32-byte seed for `Ed25519+ML-DSA-65` audit checkpoint and `ExecutionGrant` signing. |
| `COBORDUM_PQC_KEY_ID` | Optional | Key identifier for the hybrid PQC signer (default `cobordum-pqc-sig-v1`). |
| `COBORDUM_PQC_PUBLIC_KEY_FILE` | Optional | Path to PQC public key bundle JSON/base64 for read-only `audit-verify`. |
| `COBORDUM_SECRET_ENCRYPTION_KEYS` | Yes (`dev=0`) | JSON map of key IDs to 32-byte base64 AES-256-GCM KEKs (e.g., `'{"k1":"..."}'`). |
| `COBORDUM_SECRET_ENCRYPTION_ACTIVE_KEY_ID` | Yes with above | Active KEK ID inside `COBORDUM_SECRET_ENCRYPTION_KEYS`. |
| `COBORDUM_LLM_PROVIDER_KEYS_JSON` | Zone A optional | Static JSON map (`secret_id -> value` or key/value object) exposing only LLM provider keys to Zone A (`llm-worker`). |
| `COBORDUM_LLM_SECRET_ENCRYPTION_KEYS` / `_ACTIVE_KEY_ID` | Zone A optional | Dedicated KEK ring for Zone A (`llm-worker`) scoped strictly to generic LLM provider secrets. |
| `COBORDUM_SKILL_DOWNLOAD_SIGNING_KEY` | Yes (`dev=0`) | >=32-byte HMAC key (raw or base64) signing skill archive download tokens. |
| `COBORDUM_ALLOW_LOCAL_HOST_EXEC` | Optional (`0`) | Set `1`/`true` to allow local worker-host `run_command` execution (ignored in Zone A / `audit-verify`). A background job that still holds the output open 2 seconds after the command exits is stopped. |
| `COBORDUM_DOCKER_POOLS_ENABLED` | Optional (`0`) | Set `1` to enable the `docker` machine pool provider. |
| `COBORDUM_DOCKER_SOCKET` | Optional | Absolute path of a Docker socket, with or without `unix://`. Docker pools without an endpoint of their own use it. Needs `COBORDUM_DOCKER_POOLS_ENABLED=1` and is not available on Windows. |
| `COBORDUM_ALLOW_SIMULATED_PROVIDERS` | Dev only (`0`) | Requires `COBORDUM_ALLOW_INSECURE_DEV_DEFAULTS=1`; enables `mode: local_simulated` machine pools. |
| `COBORDUM_PRIVATE_ENDPOINT_CIDRS` | Optional | Comma-separated allowlist for internal/private endpoints under SSRF protection. An item is an IP or CIDR with an optional port (`10.0.1.0/24:11434`, `[fd12::/48]:11434`), or `http://hostname:port` to permit plain HTTP to that exact name and port. A hostname also needs the CIDR of each address it resolves to. For example, `http://ollama:11434,10.0.0.0/8:11434`. |
| `COBORDUM_OAUTH_ALLOWED_REDIRECT_ORIGINS` | Optional | Comma-separated `https://` allowlist origins for OAuth 2.0 PKCE `redirect_uri`. |
| `COBORDUM_OIDC_ISSUER` / `COBORDUM_OIDC_NAME` | Optional | Issuer URL and display name of an OIDC provider, listed by `GET /api/auth/connectors`. Without a client ID they are only advertised, for a client or proxy that handles sign-in itself. |
| `COBORDUM_OIDC_CLIENT_ID` / `COBORDUM_OIDC_CLIENT_SECRET` | Optional | Enable [sign-in through that provider](#sign-in-through-an-identity-provider-oidc). Omit the secret for a public client. Only `serve` and `api` read them. |
| `COBORDUM_OIDC_ALLOWED_DOMAINS` | Optional | Comma-separated email domains that may sign in through the provider, such as `example.com`. Subdomains are separate. |
| `COBORDUM_OIDC_SIGNUP` | Optional (`1`) | Set `0` to admit only users who already have an account. |
| `COBORDUM_EMAIL_WEBHOOK_URL`, `COBORDUM_EMAIL_FROM`, `COBORDUM_EMAIL_API_KEY` | Optional | HTTP email delivery adapter (defaults to console logger if unset). |
| `COBORDUM_LOG_EMAIL_BODIES` | Local development only | Set `1` to log the full console email body, including verification and reset links. Tokens are redacted by default. |
| `OLLAMA_BASE_URL` | Optional | Default Ollama base URL (`http://127.0.0.1:11434`). |
| `EXA_API_KEY` | Optional | Enables Exa-backed `web_search`. |
| `GITHUB_WEBHOOK_SECRET` / `SLACK_SIGNING_SECRET` / `DISCORD_PUBLIC_KEY` | Optional | Global webhook verification fallbacks for integrations without per-integration credentials. |

---

## 2. `cobordum-daemon` CLI

Standalone outbound machine daemon connecting over HTTPS + WebSocket to Cobordum with zero inbound ports.

### Top-Level Flags & Environment Variables

Unlike `cobordum`, these top-level `cobordum-daemon` CLI flags are **not** global — pass them **before** the subcommand (`cobordum-daemon [FLAGS] <SUBCOMMAND>`) or set the corresponding environment variables.

| Flag | Environment Variable | Default | Description |
|---|---|---|---|
| `--api-url <URL>` | `COBORDUM_API_URL` | `http://localhost:8000/api/v1` | Cobordum control-plane `/api/v1` base URL. |
| `--machine-token <TOKEN>` | `COBORDUM_MACHINE_TOKEN` | *(from `config.json`)* | Machine daemon bearer token (`cobordum_daemon_v1_...`). Prefer env var over CLI arg so tokens stay out of `ps`. |
| `--state-dir <DIR>` | `COBORDUM_DAEMON_STATE_DIR` | `~/.cobordum-daemon` | `0o700` directory holding `config.json` (`0o600`), `daemon.lock`, PID file, IPC socket, and `skills/` cache. |
| `--ipc-socket <PATH>` | `COBORDUM_DAEMON_IPC_SOCK` | `<state-dir>/daemon.sock` | Local Unix domain socket path for `cobordum-daemon call`. |
| `--broker-pubkey-json <JSON\|@PATH>` | `COBORDUM_BROKER_PUBKEY_JSON` | *(fetched/optional)* | Control-plane PQC public key JSON string or `@/path/to/pubkeys.json`. |
| `--require-pqc-grants[=<BOOL>]` | `COBORDUM_REQUIRE_PQC_GRANTS` | `false` | Require cryptographically verified `Ed25519+ML-DSA-65` `ExecutionGrant` + `ExecutionIntent` on every `ProcessOffer`. |

`install` and `start` take omitted settings from an existing `config.json`. To turn off an installed grant requirement, pass `--require-pqc-grants=false`.

### All 7 `cobordum-daemon` Subcommands

| # | Subcommand | Flags / Args | Purpose |
|---|---|---|---|
| 1 | `install` | `[--release-manifest-url <URL>] [--no-start]` | Persists atomic `0o600` `config.json` in `--state-dir` and starts the daemon in the background (unless `--no-start`). A daemon already running in that directory is stopped first. Fails if the new daemon does not come up. |
| 2 | `start` *(alias: `run`)* | `[--no-service]` | Runs the outbound HTTPS + WebSocket daemon loop, heartbeat monitor, bounded child-process supervisor, and Unix IPC listener (default subcommand when none is specified). Fails if a daemon already runs in the same `--state-dir`. |
| 3 | `stop` | — | Stops the daemon that owns `--state-dir` and cleans up the PID file and IPC socket. A stale PID file is ignored. |
| 4 | `restart` | — | Stops the running daemon and spawns a fresh background instance using persisted config. Connection flags given to `restart` apply to that instance only; `COBORDUM_*` variables do not (the token is passed via env, never argv). |
| 5 | `status` | — | Prints JSON status (`status`, `pid`, `configured`, `api_url`, `ipc_socket`, `ipc_socket_exists`, `state_dir`). |
| 6 | `uninstall` | `--yes` *(required)* | Stops the daemon and removes `config.json`, PID file, IPC socket, and local `skills/` cache. |
| 7 | `call` | `<TOOL> [INPUT_JSON]` | Sends a programmatic `ToolCallOffer` over the running daemon's local Unix IPC socket (reads optional `COBORDUM_PROCESS_ID` env var; defaults `INPUT_JSON` to `{}`) and prints the resulting `ToolCallReport`. |

One daemon runs per state directory. It holds a kernel lock on `daemon.lock` until it exits or crashes. Do not delete that file while a daemon runs. Subcommands print JSON on stdout. All logs go to stderr, also for a daemon in the foreground.

### Daemon HTTP protocol

The daemon authenticates under `/api/v1/daemon`. Bootstrap returns the installation and machine IDs, public keys, heartbeat interval and WebSocket URL template. Register with a UUID in `daemon_instance_id`, a nonempty `daemon_version` and an empty `processes` array. The server returns HTTP 201 and a runtime with a 120-second lease. It rejects nonempty process claims with HTTP 422 before replacing the current session because process reconciliation is unavailable.

Ending a runtime returns HTTP 200 and the ended record. Sleep returns HTTP 409 with `pending_work` for queued or live processes, or `not_wake_capable` for BYO machines and pool machines without supported wake settings. A successful sleep ends the runtime and keeps the machine asleep after its socket closes. Automatic wake on new work is unavailable. The daemon must register again before accepting commands.

Send diagnostic output as UTF-8 `text/plain` to `POST /api/v1/daemon/failures?stage=daemon_runtime`. The server keeps the latest report and its final 4096 characters. Send at most 4097 characters so the extra character can signal truncation.

The daemon HTTP file routes store and retrieve agent artifacts. Uploads require a filename and return HTTP 201 with the artifact ID, path, digest and byte count. Skill downloads require the offer's `revision_id` and `expires_at` query values and an `X-Skill-Download-Token` header. The older `download_token` query parameter is accepted for compatibility. Short-lived, repository-scoped Git credential issuance is unavailable and returns HTTP 503 for configured processes. The API keeps integration credentials private.

---

## 3. Authentication, Tokens & Rate Limits

### Bearer Token Wire Formats

All 4 Cobordum bearer token types follow the deterministic self-checksummed format:

```text
cobordum_<kind>_v1_<43-char-base62-secret>_<6-char-crc32-base62>
```

| Token Prefix | Principal Kind | Allowed Scope |
|---|---|---|
| `cobordum_pat_v1_...` | `user` | Full user API access matching the user's org/project RBAC roles (blocked only on browser-session-exclusive operations). |
| `cobordum_org_v1_...` | `org_api_key` | Scoped to a single org (`admin` or `member` — **never `owner`**) plus explicit per-project role assignments. |
| `cobordum_daemon_v1_...` | `machine_daemon` | Strictly restricted to `/api/v1/daemon/*` endpoints. **Never** holds org or project API roles. (Managed pools may also inject via `Authorization: Bearer provider-injected` + `X-Cobordum-Machine-Token` strictly on `/api/v1/daemon/*`.) |
| `cobordum_oauth_v1_...` | `user` (OAuth2 PKCE / Device Flow) | Strictly scoped to `/mcp` and `/api/auth/userinfo`. |

### Browser Sessions & CSRF Protection

- **Cookies:** `POST /api/auth/login` and `POST /api/auth/email/verify` set `__Host-cobordum_session` (`HttpOnly; SameSite=Lax; Path=/; Secure` on HTTPS/production; plain `cobordum_session` only on local HTTP dev) plus `cobordum_csrf`.
- **CSRF Header:** Every mutating request (`POST`, `PUT`, `PATCH`, `DELETE`) authenticated by browser session cookie **must** send the matching **`X-Cobordum-CSRF`** header.

### Sign-In Through an Identity Provider (OIDC)

Register Cobordum at the provider as a web application that uses the authorization code flow, with the redirect URI `<COBORDUM_PUBLIC_URL>/api/auth/oidc/callback`. Then set `COBORDUM_OIDC_ISSUER`, `COBORDUM_OIDC_CLIENT_ID` and, unless the client is public, `COBORDUM_OIDC_CLIENT_SECRET`. `GET /api/auth/connectors` then lists the provider with a `sign_in_url`.

| Route | Purpose |
|---|---|
| `GET /api/auth/oidc/start?return_to=/path` | Redirects the browser to the provider. `return_to` is optional and must be a path on this server. |
| `GET /api/auth/oidc/callback` | Verifies the answer, sets the same cookies as a password login and redirects to `return_to`. Without `return_to` it returns the same JSON as `POST /api/auth/login`. |

- **Accounts.** The provider's issuer and subject identify a user, not the email address. The first sign-in needs an address that the provider marks as verified (`email_verified`). It links the existing account with that address, or creates one unless `COBORDUM_OIDC_SIGNUP=0`. An account holds one identity. If the provider gives the address to a different user, that user is refused. So is a user whom the provider deleted and created again.
- **Who may sign in.** Anyone whom the provider lets in, unless `COBORDUM_OIDC_ALLOWED_DOMAINS` is set. Set it for a public provider such as Google. Every sign-in then needs a verified address in one of these exact domains.
- **Ending access.** Disabling a user at the provider prevents new sign-ins. An existing browser session lasts up to 24 hours. Personal access tokens stay valid until you revoke them, and an account that also has a password can still use it. An account created through the provider has no password, and a password reset does not add one.
- **Provider requirements.** Discovery, PKCE with S256, and ID tokens signed with RS256, ES256 or EdDSA. Endpoints follow the same [private address rules](#server--runtime-environment-variables) as other outbound requests. If the ID token has no address, Cobordum reads it from the userinfo endpoint.

### Per-Principal GCRA Rate Limits

Enforced on every authenticated API request:

| Request Class | Limit | Window | Burst |
|---|---|---|---|
| **Read** (`GET`, `HEAD`, `OPTIONS`) | `100,000` requests | `3,600s` (1 hour) | `1,000` |
| **Mutating** (`POST`, `PUT`, `PATCH`, `DELETE`) | `50,000` requests | `3,600s` (1 hour) | `1,000` |

Auth endpoints apply tighter per-identity GCRA buckets (`auth_signup`: 5/min, `auth_login`: 10/min, `auth_password_reset_request`: 5/min, `auth_device_code`: 30/min). Email buckets use the normalized address, so case and Unicode variants of one account share a limit. Each API process also accepts at most 600 signups, 1,200 device codes, and 600 starts and 600 callbacks of OIDC sign-ins per minute in total. A device code request rejects a `client_id` or `scope` longer than 2,048 bytes. An accepted password reset request returns 202 before the account is looked up. Check the API logs for `password reset request failed` if messages do not arrive. On-demand audit verification allows 6 requests per minute for each organization, and one API process runs one verification at a time.

### Retrying an agent input

Send a single `Idempotency-Key` with `POST …/agents/{agentID}/inputs`. Use a nonblank key with at most 255 printable ASCII characters or tabs. The MCP `agents_input` tool accepts the same format as `idempotency_key`. A matching retry returns the saved input with HTTP 200. Conflicting content, attribution or delivery options return 409. A key belongs to one agent and input kind. A different agent can use the same key independently.

After seven days, maintenance can remove a resolved or canceled input. It retains a scoped digest of the key and any consumed peer-message slot. A retry after cleanup receives 409 and cannot start another turn. This receipt omits the message body. The durable event history is separate. Keys already deleted by an older release cannot be recovered from cleanup.

### Retention of execution and process receipts

Maintenance removes a dual-sandbox grant and its receipt together, 14 days after the grant finished and only once its tool call is completed or gone. A grant left `running` has an unknown external outcome and is kept. Daemon report receipts are removed after 14 days once their process is final. A replayed report for such a process is still rejected.

### Request errors

For matched `/api/v1` operations, request decoding failures return JSON with `error` and `code`. Handle the HTTP status and the stable code in clients. The message omits rejected input values.

| HTTP status | Code | Request problem |
|---|---|---|
| 400 | `invalid_request` | Malformed JSON or invalid path or query syntax |
| 413 | `request_too_large` | Request body exceeds its size limit |
| 415 | `unsupported_media_type` | Missing or unsupported content type |
| 422 | `unprocessable` | The JSON structure or field types do not match the request schema |

Individual operations can return more specific errors, including `validation_failed` with field issues. Check the response content type before decoding. Successful downloads can return file bytes, SSE uses `text/event-stream`, and an upgraded daemon connection uses WebSocket frames. Responses to `HEAD` and HTTP 204 have no body. Unmatched routes, unsupported methods and endpoints outside `/api/v1` may return plain text or an empty body.

---

## 4. HTTP API Endpoint Groups (231 OpenAPI Operations)

All versioned endpoints live under `/api/v1`; public auth, OIDC, MCP, and inbound webhook endpoints live at top-level paths. See [`api/openapi/openapi.yaml`](../api/openapi/openapi.yaml) for full schemas and status codes.

| Group | Base Path(s) | Key Operations |
|---|---|---|
| **System & Discovery** | `/healthz`, `/readyz`, `/api/openapi.yaml`, `/api/web-config`, `/install/cobordum-daemon.sh`, `/.well-known/*` | Health/readiness probes, live OpenAPI YAML, SHA-256 daemon install script, OIDC/OAuth/JWKS/MCP discovery. |
| **Auth, OAuth2 PKCE & Device Flow** | `/api/auth/*`, `/oauth/authorize`, `/oauth/token`, `/api/mcp-oauth/callback` | Email signup/verify, login/logout, password reset, OAuth2 S256 PKCE (explicit `POST` consent required), Device Authorization flow, OIDC connectors, `/api/auth/userinfo`. |
| **Identity, PATs & Invitations** | `/api/v1/me`, `/api/v1/personal-access-tokens`, `/api/v1/invitations`, `/api/v1/tool-catalog`, `/api/v1/mcp-servers`, `/api/v1/pqc/public-keys` | User profile, PAT lifecycle, org invitations, 33 built-in tools catalog, MCP registry search, hybrid PQC public key bundle (`Ed25519+ML-DSA-65` + `X25519+ML-KEM-768`). |
| **Organizations, Projects, Members & API Keys** | `/api/v1/orgs/{orgID}`, `/members`, `/api-keys`, `/invitations`, `/projects/{projectID}`, `/actors` | Multi-tenant org/project CRUD, org overview, quick assistant agent creation, member/API-key RBAC role management, external actor upsert. |
| **Tamper-Evident Audit Ledger** | `/api/v1/orgs/{orgID}/audit-logs`, `/audit-logs/verify` | List SHA3-256 hash-chained audit entries and run on-demand chain + PQC checkpoint verification (`OrgManage`). |
| **Budgets & Usage** | `/api/v1/orgs/{orgID}/budgets`, `/usage`, `/usage/timeseries`, `/projects/{projectID}/usage` | Hierarchical spend limits (`org` > `project` > `profile` > `agent`) and token/USD usage aggregation & timeseries. |
| **Secrets, Skills & Virtual Memory** | `/api/v1/orgs/{orgID}/secrets`, `/skills`, `/projects/{projectID}/memory-stores` | AES-256-GCM envelope secrets (5 kinds: `generic`, `oauth_token_set`, `slack_app_credentials`, `github_app_credentials`, `aws_credentials`), MCP OAuth flows, versioned skills, project grants, and `/memory` store file CRUD. |
| **Model Providers & Grants** | `/api/v1/orgs/{orgID}/model-provider-configs`, `/model-provider-configs/{modelProviderConfigID}/models`, `/projects/{projectID}/model-grants` | Provider configs, live model catalog discovery, configured models with pricing, and per-project model grants with token caps. |
| **Agent Configs, Profiles & Runtime** | `/api/v1/orgs/{orgID}/projects/{projectID}/agent-configs`, `/agent-profiles`, `/agents`, `/tool-calls`, `/interactions` | Immutable compiled configs, batch config edit, MCP tool discovery, profiles, agent launch/archive/cancel/live-config update, input queue/steering/backlog, turns/traces, events, SSE streaming, tool call result submission, human interaction resolution, and artifact downloads. |
| **Machines, Pools & Daemon Protocol** | `/api/v1/orgs/{orgID}/machines`, `/machine-pools`, `/projects/{projectID}/machine-grants`, `/machine-pool-grants`, `/api/v1/daemon/*` | BYO record creation (`/machines`), enrollment with a one-time token and optional project grants (`/machines/connect`), daemon token mint/revoke, [machine pools, quotas and provisioning](./multi-installation.md#managed-machine-pool-providers), [daemon sessions, failure reports, skill archives and artifact transfers](#daemon-http-protocol). |
| **Cron Triggers, Webhooks & OTel** | `/api/v1/orgs/{orgID}/projects/{projectID}/cron-triggers`, `/event-webhooks`, `/otel-exporters` | 5-field IANA cron schedules + manual `/run`, signed event webhooks (5 event types), OTel exporters (`otel`, `langfuse`, `braintrust`, `langsmith`). |
| **Integrations & Inbound Webhooks** | `/api/v1/orgs/{orgID}/projects/{projectID}/integrations`, `/api/integrations/{slack,discord,github}/*` | `slack_thread`, `discord_thread`, `github_pr` setup/subscriptions/repo listing + cryptographically verified inbound webhooks. |
| **Multi-Agent Swarms** | `/api/v1/orgs/{orgID}/projects/{projectID}/swarms/validate`, `/swarms/run` | Remote compilation/validation and execution of declarative multi-agent swarms (with optional `external_configs` map for `config_file:` modules). |
| **Open Factory Spec (OFS v0.2.0)** | `/api/v1/orgs/{orgID}/projects/{projectID}/open-factory/validate`, `/open-factory/run`, `/open-factory/runs`, `/open-factory/runs/{runID}`, `/open-factory/runs/{runID}/resume`, `/open-factory/benchmark`, `/open-factory/trigger` | [Saved gate decisions](./open-factory-spec.md#resuming-a-human-gate), [completed worker responses](./open-factory-spec.md#resuming-a-worker-after-a-tool-pause), remote OFS v0.2.0 bundle validation, blueprint/stage/automation/worker execution with human gates and scorers, comparative benchmark suites, and authenticated webhook automation triggers. |
| **Evals & Self-Recursive Learning** | `/api/v1/orgs/{orgID}/projects/{projectID}/eval-suites`, `/eval-runs/{runID}`, `/learning-cycles` | Eval suite creation and execution plus bounded, eval-gated self-recursive learning cycles (`1..=5` generations). |

---

## 5. SSE Real-Time Event Streaming

Stream durable and live agent events via:

```text
GET /api/v1/orgs/{orgID}/projects/{projectID}/agents/{agentID}/events/stream
```

- **Query parameters:**
  - `after_sequence=<i64>` replays durable events strictly after the given SSE `id`. When the request also has a `Last-Event-ID` header, the larger value wins.
  - `stream_deltas=true|false` — include token-by-token `model_output_delta` streaming events (default `false`).
- Save the SSE `id` for each stream. A root stream assigns one increasing position across all descendants. A direct subagent stream uses the subagent's sequence. The JSON `sequence` always belongs to the event's owner.
- When upgrading a mixed root and descendant stream from per-agent IDs, replay from zero once and deduplicate by the event's JSON `id`. Root-only and direct subagent streams retain their existing positions.
- The server rechecks the credential, account and project role every 10 seconds. After a revocation, a stream can deliver events for up to about 10 seconds more before it closes. Reconnecting then returns 401 or 403. If the database cannot confirm access for 30 seconds, the stream sends an `error` event and closes. Reconnect from the last event ID.

```bash
curl -N \
  -H "Authorization: Bearer ${COBORDUM_TOKEN}" \
  -H "Last-Event-ID: 0" \
  "${COBORDUM_URL}/api/v1/orgs/${COBORDUM_ORG}/projects/${COBORDUM_PROJECT}/agents/${AGENT_ID}/events/stream?stream_deltas=true"
```

---

## 6. Built-In `/mcp` JSON-RPC 2.0 Server (75 Tools)

Cobordum exposes a Streamable HTTP MCP endpoint for managing resources.

- **Endpoint:** `POST /mcp` (authenticated via Bearer token — including `cobordum_oauth_v1_...` — or browser session + `X-Cobordum-CSRF`)
- **Server Card:** `GET /mcp/server-card` (`application/mcp-server-card+json`, reports `tools_count: 75`)
- **OAuth Protected Resource Metadata:** `GET /.well-known/oauth-protected-resource/mcp`

### Choosing a protocol

For version `2026-07-28`, include the [request metadata](https://modelcontextprotocol.io/specification/2026-07-28/basic/index) and matching [Streamable HTTP headers](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http) shown below. [Discovery](https://modelcontextprotocol.io/specification/2026-07-28/server/discover) returns the supported versions, capabilities and server identity. Send `tools/list` to obtain the 75 tools and their input schemas. For `tools/call`, set `Mcp-Name` to the same tool name as `params.name`. Each call needs a string or integer ID. A supplied browser origin must match the configured public URL.

Version `2025-11-25` uses the [legacy handshake](https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle). Send `initialize`, then `notifications/initialized` without an ID. The notification receives HTTP 202 and an empty body. Existing management scripts may omit the MCP headers if they also omit the modern routing metadata. A partial set of modern headers is rejected.

The outbound client handles a single completed result. It cannot answer multi-round input requests or forward optional `x-mcp-header` tool parameters. Discovery can probe the legacy protocol. The client remembers the version of each endpoint. If it is unknown, a tool call starts with the same read-only probe. After that, a call only switches protocols after a matching method or supported-version rejection. A timeout or bare HTTP error leaves the remote outcome unknown. Check the target service before retrying.

### Management tools

`agents_events_list` accepts one exclusive cursor, `after_sequence` or `before_sequence`, with a `limit` of 1–500. Check `has_more` and continue with `next_after_sequence` or `next_before_sequence` in the same direction.

| Category | Count | Tools |
|---|---|---|
| **Identity & Tenancy** | 5 | `whoami`, `orgs_list`, `orgs_create`, `projects_list`, `projects_create` |
| **Agents, Configs, Events & Interactions** | 12 | `agents_list`, `agents_get`, `agents_launch`, `agents_update`, `configs_get`, `configs_create`, `agents_input`, `agents_cancel`, `agents_archive`, `agents_events_list`, `agents_interactions_list`, `agents_interactions_resolve` |
| **Machines & Pools** | 10 | `machines_list`, `machines_get`, `machines_create`, `machines_update`, `machines_delete`, `pools_list`, `pools_get`, `pools_create`, `pools_update`, `pools_delete` |
| **Model Providers & Models** | 10 | `model_providers_list`, `model_providers_get`, `model_providers_create`, `model_providers_update`, `model_providers_delete`, `model_providers_catalog`, `models_list`, `models_create`, `models_update`, `models_delete` |
| **Secrets** | 5 | `secrets_list`, `secrets_get`, `secrets_create`, `secrets_update`, `secrets_delete` |
| **Skills** | 3 | `skills_list`, `skills_get`, `skills_delete` |
| **Profiles & Tool Catalog** | 7 | `profiles_list`, `profiles_get`, `profiles_create`, `profiles_update`, `profiles_rename`, `profiles_delete`, `tools_catalog` |
| **Cron Triggers** | 5 | `crons_list`, `crons_get`, `crons_create`, `crons_update`, `crons_delete` |
| **Project Grants** | 18 | `grant_skills_{list,add,delete}`, `grant_secrets_{list,add,delete}`, `grant_machines_{list,add,delete}`, `grant_pools_{list,get,add,edit,delete}`, `grant_models_{list,add,edit,delete}` |

```bash
# Discover MCP server card
curl -sS "${COBORDUM_URL}/mcp/server-card"

# List all 75 tools via JSON-RPC 2.0
curl -sS -X POST "${COBORDUM_URL}/mcp" \
  -H "Authorization: Bearer ${COBORDUM_TOKEN}" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -H "Mcp-Protocol-Version: 2026-07-28" \
  -H "Mcp-Method: tools/list" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{
    "io.modelcontextprotocol/protocolVersion":"2026-07-28",
    "io.modelcontextprotocol/clientCapabilities":{}
  }}}'
```

---

## 7. Dedicated Internal Observability Port (`:9090`)

Prometheus metrics are **never** exposed on the public `:8000` API router. Cobordum binds a separate internal observability router on `--metrics-addr` (default `0.0.0.0:9090`):

| Route | Content-Type | Purpose |
|---|---|---|
| `GET /metrics` | `text/plain; version=0.0.4; charset=utf-8` | Prometheus scrape endpoint (HTTP request counters/histograms, active SSE stream gauge, execution metrics). Requests without a matching route share `route="unmatched"`, and nonstandard methods share `method="OTHER"`. Scraped by `deploy/k8s/base/servicemonitor.yaml`. |
| `GET /healthz` | `application/json` | Liveness probe (`{"status":"ok"}`, `Cache-Control: no-store`). |
| `GET /readyz` | `application/json` | Readiness probe verifying database connectivity and reporting `sandbox_mode`, `pqc_signer`, and `pqc_kem`. |

Each process reports only its own counters. Queued turns record model, tool, guardrail and contract metrics in the workers, so scrape every role and aggregate over the series. `worker`, `llm-worker`, `exec-worker` and `maintenance` serve the same routes when `--metrics-addr` is set. Give each role on a shared host its own address. If the port of such a role is taken, it logs an error and works without metrics. The Kubernetes manifests set the address for every role and add a `PodMonitor` for these roles. Network policies admit port 9090 only from the monitoring namespaces.

In addition, every public HTTP request on `:8000` propagates W3C `traceparent` headers automatically.
