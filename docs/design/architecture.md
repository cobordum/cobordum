# System Architecture

This document describes Cobordum's internal Hexagonal Rust workspace layout, minimal-infrastructure storage and pub/sub architecture, deterministic agent execution scheduler, context compaction engine, race-free SSE replay pipeline, and outbound `cobordum-daemon` WebSocket protocol.

For operational guides and related design documents, see:
- [Documentation Index](../README.md) · [Project Overview](../../README.md)
- [Getting Started](../getting-started.md) · [Multiple Installations, Tenants & Machines](../multi-installation.md) · [Building Software Factories](../software-factories.md)
- [Security & Dual-Sandbox Design](./security-and-dual-sandbox.md) · [Formal Verification & CI/CD Evidence](./formal-verification-and-evidence.md)

---

## 1. Strict Hexagonal Workspace Layout

Cobordum is structured as a 7-crate Rust 2024 workspace (MSRV `1.88`) with `unsafe_code = "forbid"` enforced across every crate via `[workspace.lints.rust]`. Dependencies point strictly inward toward `cobordum-domain`; outer driving and driven adapters communicate exclusively through segregated port traits in `cobordum-ports`.

```mermaid
flowchart TB
    subgraph Driving["Driving Adapters & Composition Roots"]
        CLI["cobordum-cli<br/>(12 subcommands: serve, api, worker, llm-worker,<br/>exec-worker, maintenance, migrate, audit-verify,<br/>validate, run, swarm, eval)"]
        HTTP["cobordum-http (Axum 0.8)<br/>Public :8000 (211 OpenAPI routes, SSE, WS, /mcp 75 tools)<br/>Isolated :9090 (/metrics, /healthz, /readyz)"]
        DAEMON["cobordum-daemon<br/>(Outbound WS client, PQC grant verifier,<br/>ProcessSupervisor, Unix IPC daemon.sock)"]
    end

    subgraph Core["Hexagonal Core"]
        APP["cobordum-app<br/>(8 Application Services + AppDeps DI Container)"]
        PORTS["cobordum-ports<br/>(11 Segregated Port Modules, zero infra deps)"]
        DOMAIN["cobordum-domain<br/>(Pure core: zero async/HTTP/SQL/FS deps,<br/>48 PublicId prefixes, 33 built-in tools)"]
    end

    subgraph Driven["Driven Adapters (cobordum-adapters)"]
        SQL["UnifiedSqlStore<br/>(SQLite WAL / PostgreSQL 17, 8 tables)"]
        BUS["EventBus<br/>(InMemoryEventBus / PostgresNotifyEventBus)"]
        RL["InMemoryGcraRateLimiter<br/>(GCRA token bucket, 65,536 cap)"]
        PQC["HybridPqcSigner / HybridPqcKem<br/>Aes256GcmEnvelopeCrypto / Argon2id"]
        LLM["ReqwestModelProvider<br/>(4 ModelApiFormats + SSRF DNS pinning)"]
        MACH["UnifiedMachinePoolProvider<br/>(14 SandboxProviderKinds) + TokioLocalExecAdapter"]
        EXT["StreamableHttpMcpClient / HttpWebAccessAdapter<br/>PrometheusMetrics / HttpOutboundDeliveryAdapter"]
    end

    CLI --> HTTP
    CLI --> APP
    CLI --> Driven
    HTTP --> APP
    HTTP --> PORTS
    HTTP --> DOMAIN
    DAEMON --> DOMAIN
    DAEMON --> PQC
    APP --> PORTS
    APP --> DOMAIN
    PORTS --> DOMAIN
    Driven --> PORTS
    Driven --> DOMAIN
```

### Crate Responsibilities & Dependency Boundaries

| Crate | Layer | Responsibilities & Key Invariants |
|---|---|---|
| `cobordum-domain` | Domain Core | Pure Rust types, validation, state machines, and cryptographic domain contracts. **Zero** async runtime (`tokio`), HTTP, SQL, or filesystem dependencies (enforced automatically in CI by `hexagonal_domain_purity`). Defines all **48** `IdKind` / `PublicId` prefixes, **33** static built-in tools (`builtin_tool_catalog`), `SelectNext` scheduler, `plan_compaction`, `SandboxContract`, RBAC `action_implies` DAG, `GuardrailPolicy`, `SsrfPolicy`, `AuditEntry`, `BearerTokenKind`, and `DaemonWsMessage`. |
| `cobordum-ports` | Port Interfaces | 11 SOLID-segregated async/sync port modules (`clock`, `crypto`, `event_bus`, `machine_provider`, `mcp`, `model_provider`, `observability`, `rate_limit`, `sandbox_zone`, `storage`, `web_access`). Depends only on `cobordum-domain`, `async-trait`, `futures`, `bytes`, `chrono`, `uuid`, and `serde`. |
| `cobordum-app` | Application Core | Orchestrates domain logic through `AppDeps` (`Arc<dyn ...Port>`). Implements 8 services: `AgentRuntimeService`, `AuditService`, `AuthOrgService`, `ContractBrokerService`, `EvalLearningService`, `PlatformService` (30 maintenance jobs + 75 `/mcp` server tools), `SecretSkillMemoryService`, and `SwarmService`. |
| `cobordum-adapters` | Driven Adapters | Concrete infrastructure implementations: `UnifiedSqlStore`, `InMemoryEventBus`, `PostgresNotifyEventBus`, `InMemoryGcraRateLimiter`, `HybridPqcSigner`, `HybridPqcKem`, `Aes256GcmEnvelopeCrypto`, `Argon2idPasswordHasher`, `SsrfValidatingResolver` / `PortScopedSsrfResolver`, `ReqwestModelProvider` (4 API formats: `openai-responses`, `openai-chat-completions`, `anthropic-messages`, `ollama-native`; 3 variants: `default`, `openrouter`, `bedrock`), `UnifiedMachinePoolProvider` (14 providers), `TokioLocalExecAdapter`, `StreamableHttpMcpClient`, `HttpWebAccessAdapter`, `PrometheusMetrics`, `ConsoleEmailAdapter` / `HttpEmailAdapter`, and `HttpOutboundDeliveryAdapter`. |
| `cobordum-http` | Driving Adapter | Axum 0.8 HTTP/SSE/WebSocket/MCP server. Depends strictly on `cobordum-domain`, `cobordum-ports`, and `cobordum-app` (never on `cobordum-adapters`). Serves two isolated routers: `build_router` on `:8000` (139 paths / **211** OpenAPI 3.1.2 operations, SSE streaming, daemon WS, `/mcp` JSON-RPC 2.0 with **75** tools, and `/api/openapi.yaml`) and `build_metrics_router` on `:9090` (`/metrics`, `/healthz`, `/readyz`) so Prometheus scrapes and kubelet probes are isolated from public ingress and never pollute API SLO counters. |
| `cobordum-cli` | Composition Root | Single `cobordum` binary wiring ports to adapters according to `RuntimeRole` across **12** subcommands (`serve`, `api`, `worker`, `llm-worker`, `exec-worker`, `maintenance`, `migrate`, `audit-verify`, `validate`, `run`, `swarm`, `eval`). |
| `cobordum-daemon` | Outbound Host Agent | Standalone `cobordum-daemon` binary (**7** subcommands: `install`, `start`/`run`, `stop`, `restart`, `status`, `uninstall`, `call`). Connects outbound over HTTPS + WebSocket with zero inbound ports, verifies PQC `ExecutionGrant`s, supervises processes, and exposes a bounded local Unix IPC socket (`daemon.sock`). |

### Canonical Public Identifiers (`PublicId`)

Every externally visible entity uses a strongly typed `PublicId` formatted as `<prefix>_<26-char lowercase RFC 4648 base32 UUIDv7>` (`crates/cobordum-domain/src/public_id.rs`). Decoding enforces exact length (26), lowercase RFC 4648 base32 alphabet (`a-z`, `2-7`), non-nil UUID, and canonical round-trip equality (zero trailing padding bits).

All **48** unique `IdKind` prefixes are verified for collision freedom in unit and property tests:

`org`, `inst`, `usr`, `actr`, `proj`, `agt`, `acfg`, `aprf`, `cron`, `whk`, `bdg`, `otx`, `itg`, `ipc`, `isub`, `itgt`, `pat`, `evt`, `ain`, `amb`, `trn`, `int`, `mcc`, `ccp`, `tcl`, `mpo`, `mch`, `mdt`, `drt`, `pmg`, `pmpg`, `prc`, `pac`, `art`, `oinv`, `sec`, `sgr`, `mpc`, `mdl`, `mrev`, `pmog`, `mst`, `skl`, `skr`, `skg`, `oak`, `moaf`, `ioaf`.

---

## 2. Minimal-Infrastructure Design

Cobordum eliminates ancillary stateful infrastructure by consolidating persistence, pub/sub, blobs, virtual memory workspaces, leader election, and rate limiting into the database and process runtime.

| Concern | Traditional Multi-Service Stack | Cobordum Local (`cobordum serve`) | Cobordum Kubernetes (`deploy/k8s/`) |
|---|---|---|---|
| **Primary Database** | PostgreSQL + migrations service | Embedded **SQLite** (WAL mode, 5s busy timeout, auto-migrated) | **PostgreSQL 17** (sole stateful dependency; `migrate` Job) |
| **Pub/Sub & Live SSE Fan-out** | Redis Pub/Sub / Kafka | `InMemoryEventBus` (`tokio::sync::broadcast`) | `PostgresNotifyEventBus` (`LISTEN/NOTIFY` + replay wakeup) |
| **Rate Limiting** | Redis Lua scripts | `InMemoryGcraRateLimiter` (per-pod GCRA) | `InMemoryGcraRateLimiter` (per-pod GCRA, zero Redis) |
| **Artifact & Skill Blobs** | S3 / MinIO / RustFS | SQLite `blobs` table (`BLOB`) | PostgreSQL `blobs` table (`BYTEA`) — zero S3 required |
| **Agent Shared Memory** | Shared RWX NFS / EFS PVC | SQLite `memory_files` table | PostgreSQL `memory_files` table — zero RWX PVC |
| **Leader Election (Maintenance)** | ZooKeeper / etcd / Redis lock | `maintenance_leases` table (30s TTL) | `maintenance_leases` table (30s TTL atomic upsert) |
| **Ingress / L7 Routing** | Tightly coupled Nginx Ingress | Direct `:8000` (API) + `:9090` (metrics) | Ingress-agnostic (`Ingress` in base; `HTTPRoute` in `gateway-api` overlay; **zero Nginx annotations**) |
| **Container Runtime** | Debian/Ubuntu + shell + libc | Native binary (`cargo run`) | Static musl binaries in `gcr.io/distroless/static-debian13:nonroot` (UID `65532`, zero shell) |

---

## 3. Unified SQL Storage (`UnifiedSqlStore`)

`UnifiedSqlStore` (`crates/cobordum-adapters/src/storage_sql.rs`) implements six segregated storage ports (`ResourceStorePort`, `AgentEventStorePort`, `BlobStorePort`, `MemoryFileStorePort`, `AuditLogPort`, `ClusterHealthPort`) over a single SQLx connection pool supporting both `sqlite://` (pool size 16 for files / 1 for `:memory:`, WAL mode, foreign keys enabled, Windows drive-letter URL normalization) and `postgres://` (pool size 32).

All UTC timestamps are serialized with fixed-width RFC 3339 nanoseconds (`YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ`) via `fmt_ts()` so lexicographical `TEXT` comparisons remain strictly monotonic in both SQLite and PostgreSQL.

### Exact 8-Table Schema

| Table | Primary Key | Key Columns & Indexes | Purpose |
|---|---|---|---|
| `resources` | `(kind, id)` | `org_id`, `project_id`, `parent_id`, `name`, `state`, `payload` (JSON `TEXT`), `created_at`, `updated_at`, `deleted_at`. Indexes: `idx_resources_org`, `idx_resources_proj`, `idx_resources_parent`, `idx_resources_kind_state`, `idx_resources_name`. | Durable store for all platform entities, configs, turns, tool calls, processes, secrets envelopes, and Dual-Sandbox grants/receipts, supporting atomic CAS `transition_state(kind, id, expected, next)`. |
| `agent_events` | `(agent_id, sequence)` | `turn_id`, `event_kind`, `payload`, `created_at`. Index: `idx_agent_events_turn`. | Append-only per-agent monotonic event log powering execution replay, SSE resume, and context reconstruction. |
| `agent_runtime_locks` | `agent_id` | `lock_id`, `worker_id`, `lease_expires_at`, `cancel_requested_at`. | Lease-based exclusive agent execution locks (`DEFAULT_LEASE_DURATION_SECONDS = 90`, clamped `15..=1800`) and cooperative cancel signaling. |
| `blobs` | `key` | `digest`, `content` (`BLOB` / `BYTEA`), `created_at`. | Content-addressed storage for artifacts and skill archives without requiring S3. |
| `memory_files` | `(store_id, path)` | `content` (`BLOB` / `BYTEA`), `size_bytes`, `digest`, `updated_at`. | Virtual shared memory filesystem (`/memory/<store>/...`) eliminating RWX PVCs across pods. |
| `audit_entries` | `sequence` | `org_id`, `project_id`, `actor_id`, `category`, `action`, `resource_id`, `outcome`, `trace_id`, `sandbox_zone`, `details`, `occurred_at`, `prev_hash`, `entry_hash`. Index: `idx_audit_org(org_id, sequence)`. | Append-only SHA3-256 hash-chained tamper-evident security audit ledger. |
| `audit_checkpoints` | `sequence` | `tip_hash`, `signed_at`, `signer_key_id`, `hybrid_signature_b64`. | Hybrid `Ed25519+ML-DSA-65` signed audit chain tip checkpoints. |
| `maintenance_leases` | `lease_key` | `holder_id`, `expires_at`. | Lease-based leader election for the 30-job maintenance runner in **both** SQLite and PostgreSQL. |

### Leader Election (`maintenance_leases`, 30-Second TTL)

`ClusterHealthPort::try_advisory_leader_lock("cobordum_maintenance_leader")` uses identical atomic lease semantics in **both SQLite and PostgreSQL** via the `maintenance_leases` table (rather than session-scoped Postgres advisory locks that are fragile across pooled connections):

```sql
INSERT INTO maintenance_leases (lease_key, holder_id, expires_at)
VALUES ($1, $2, $3)
ON CONFLICT(lease_key) DO UPDATE
SET holder_id = EXCLUDED.holder_id, expires_at = EXCLUDED.expires_at
WHERE maintenance_leases.expires_at < $4 OR maintenance_leases.holder_id = $2
```

- Each `UnifiedSqlStore` instance generates a unique `instance_id` (`Uuid::new_v4()`).
- Lease TTL is **30 seconds** (`now + Duration::seconds(30)`).
- A pod acquires or renews leadership iff `rows_affected() > 0` (either no lease existed, the existing lease expired, or this same `instance_id` already holds it).
- If the active leader pod crashes or loses database connectivity, another `cobordum maintenance` replica takes over automatically after at most 30 seconds.

---

## 4. Zero-Redis Pub/Sub & Rate Limiting

### Event Bus (`crates/cobordum-adapters/src/event_bus.rs`)

Cobordum automatically selects its `EventBusPort` implementation at startup from `store.pg_pool()`:

1. **`InMemoryEventBus` (SQLite / Single-Node)**:
   - Uses a `DashMap<PublicId, broadcast::Sender<SseStreamEvent>>` for agent streams and a `broadcast::Sender<WorkerControlSignal>` for worker control signals (`CHANNEL_CAPACITY = 512`).
   - Idle agent channels with `receiver_count() == 0` are pruned lazily on publish and proactively whenever active channel count exceeds `PRUNE_IDLE_CHANNELS_THRESHOLD = 256`, preventing unbounded memory growth.
   - Lagged receivers log a warning and skip dropped broadcast frames (SSE durability is guaranteed by the SQL event log + `Last-Event-ID`).

2. **`PostgresNotifyEventBus` (PostgreSQL / Multi-Pod Kubernetes)**:
   - Wraps a local `InMemoryEventBus` plus a persistent background `PgListener` task listening on two channels:
     - `cobordum_agent_events` — live SSE events (`PgStreamEnvelope` or `PgReplayWakeupEnvelope`)
     - `cobordum_worker_control` — worker wake/cancel signals (`PgControlEnvelope`)
   - **Zero-echo deduplication**: Every instance tags outbound envelopes with its random `origin_instance_id: Uuid`. Local subscribers are notified immediately in memory; the background `PgListener` drops self-originated notifications so each event is delivered once locally and once on every remote pod.
   - **8 KiB PostgreSQL `NOTIFY` payload guard (`PG_NOTIFY_SAFE_MAX_BYTES = 7500`)**: If the serialized `PgStreamEnvelope` is `>= 7500` bytes, `publish_agent_stream` instead emits a compact `PgReplayWakeupEnvelope` containing `{ origin_instance_id, stream_agent_id, event_agent_id, sequence }`. Remote listeners fetch the full row from `agent_events(agent_id = event_agent_id, sequence = sequence)` and fan it out to local subscribers keyed by `stream_agent_id` (preserving root-agent fan-out for descendant subagents).

### GCRA Rate Limiter (`crates/cobordum-adapters/src/rate_limit.rs`)

`InMemoryGcraRateLimiter` implements the Generic Cell Rate Algorithm (Theoretical Arrival Time per bucket key in a `DashMap<String, Instant>`):

- **Throttled eviction (`EVICTION_THRESHOLD = 4096`)**: Expired TAT entries (`*tat <= now`) are swept via an atomic CAS on `last_evict_sec` at most once per second, avoiding O(N) scans per request.
- **Hard memory cap (`MAX_BUCKETS = 65_536`)**: Protects control-plane pods against key-spray DoS; if eviction cannot free a slot for a brand-new bucket key, the request is rejected with `retry_after_seconds: 1` while existing keys continue operating normally.
- **Overflow-safe duration math**: Computed emission and burst intervals are clamped to `MAX_SAFE_DURATION_SECS` (1 year) and added/subtracted via `checked_add` / `checked_sub` so extreme limit/window/burst inputs can never panic.
- Applied per authenticated principal on HTTP routes (`AuthPrincipal`: read bucket `100_000/hr`, write bucket `50_000/hr`, burst `1000`).

---

## 5. Agent Execution Engine

### `SelectNext` Priority Scheduler (`crates/cobordum-domain/src/execution.rs`)

Every agent tick evaluates the pure, deterministic function `select_next(view: &ExecutionView, now: DateTime<Utc>) -> DomainResult<SelectionResult>`, after validating structural invariants (`validate_view`):

- `tool_batch` and `output_limit` are strictly **mutually exclusive**.
- All head pointers must be `None` when `turn` is `None`.
- `compaction_context` requires an active `normal_context` with matching `input_event_sequence`.

```mermaid
flowchart TD
    START["select_next(view, now)"] --> V["validate_view(view)"]
    V --> P1{"1. state == Archived?"}
    P1 -- Yes --> W_ARCH["SelectedWork::None<br/>WaitKind::Archived"]
    P1 -- No --> P2{"2. Active tool_batch<br/>stop_seq <= batch.seq<br/>& has_incomplete?"}
    P2 -- "Yes & has_runnable" --> W_TOOL["SelectedWork::Tool"]
    P2 -- "Yes & !has_runnable" --> W_TB["SelectedWork::None<br/>WaitKind::ToolBatch"]
    P2 -- No --> P3{"3. inputs.steering?"}
    P3 -- Yes --> W_STEER["SelectedWork::Input<br/>(AdmitAllSteering)"]
    P3 -- No --> P4{"4. Model Candidate 1..7<br/>(Initial > Retry > Semantic > Config ><br/>Tools > OutputLimit > Checkpoint)"}
    P4 -- "ready_at <= now" --> W_MODEL["SelectedWork::Model<br/>(origin, kind, ready_at)"]
    P4 -- "ready_at > now" --> W_DEAD["SelectedWork::None<br/>WaitKind::ModelDeadline"]
    P4 -- None --> P5{"5. inputs.queued?"}
    P5 -- Yes --> W_QUEUE["SelectedWork::Input<br/>(AdmitOneQueued)"]
    P5 -- No --> W_IDLE["SelectedWork::None<br/>WaitKind::Idle"]
```

Model candidate priority order (strictly evaluated 1 through 7):
1. **`ModelOrigin::Initial` (`Start`)**: Turn opened (`max_context_input_sequence < turn.first_opening_sequence`).
2. **`ModelOrigin::Retry` (`Resume`)**: Governing context failed with `RecoveryKind::Retry` and a scheduled `retry_at`, with no newer semantic events.
3. **`ModelOrigin::Semantic` (`Start`)**: Newer semantic event superseded the governing context (`latest_semantic_sequence > gov.input_event_sequence`).
4. **`ModelOrigin::Config` (`Start`)**: Live config change event arrived after `max_normal_input_sequence`.
5. **`ModelOrigin::Tools` (`Continue`)**: Active `tool_batch` completed all calls (`batch_calls == batch_results == batch_events`).
6. **`ModelOrigin::OutputLimit` (`Continue`)**: Prior model call hit `max_tokens` (`output_limit.event_sequence > max_normal_input_sequence`).
7. **`ModelOrigin::Checkpoint` (`Start`)**: Compaction checkpoint completed and is ready to resume normal generation.

Retry backoff (`model_retry_backoff`) is deterministic: `1s * 2^(attempt - 1)` capped at `30s`, jittered into `[80%, 120%]` using 32-bit FNV-1a over `"{context_id}:{attempt_number}"`, capped at `30s`, and bounded below by any provider `Retry-After` duration. Limits include `MAX_MODEL_CALL_RETRIES_PER_OPERATION = 8`, `MAX_PENDING_AGENT_CONTENT_INPUTS = 50`, `MAX_SCHEDULED_AGENT_CONTENT_INPUTS = 25`, and `MAX_SELF_SCHEDULED_CRONS = 32`.

### Crash-Recovery Non-Reexecution

Tool calls follow a strict finite state machine (`ToolCallState::can_transition_to`):

```mermaid
stateDiagram-v2
    [*] --> AwaitingAuthorization
    AwaitingAuthorization --> AwaitingPermission
    AwaitingAuthorization --> Ready
    AwaitingAuthorization --> Completed : "AlwaysDeny / Canceled"
    AwaitingPermission --> Ready : "Human Approved"
    AwaitingPermission --> Completed : "Human Denied / Canceled"
    Ready --> Running
    Ready --> Completed : "Canceled"
    Running --> Waiting
    Running --> Completed : "Succeeded / Failed / Lease Reaped"
    Waiting --> Completed
    Completed --> [*]
```

- `ToolCallState::Completed` is **strictly absorbing** (`can_transition_to` returns `false` for every target state).
- If a worker crashes mid-execution and its runtime lease expires, the reaper transitions interrupted `Running` calls directly to `Completed` with `INTERRUPTED_TOOL_MESSAGE` (`"Tool call was interrupted; its external outcome is unknown."`) so non-idempotent side effects are **never** silently re-executed.
- Both `SelectNext` properties and crash-recovery non-reexecution are formally proved in [`formal/proof_01_state_machine.smt2`](./formal-verification-and-evidence.md#proof-1--agent-execution-state-machine-formalproof_01_state_machinesmt2-8-theorems).

### Context Compaction Boundaries (`crates/cobordum-domain/src/compaction.rs`)

When conversation history approaches a model's context limit, `plan_compaction` selects a safe prefix `[event_sequence_start, event_sequence_end]` for summarization:

- **Token estimation**: CJK-aware formula `(len(bytes) - cjk_bytes + 3) / 4 + cjk_runes` (handling Hiragana, Katakana, CJK Unified/Ext A/Compatibility, and Hangul), plus constants `DEFAULT_IMAGE_TOKEN_ESTIMATE = 4_784`, `DEFAULT_BINARY_DOC_TOKEN_ESTIMATE = 8_192`, `MAX_RECENT_TAIL_TOKENS = 20_000`, and safety margin `clamp(context_tokens / 20, 1024 if ctx >= 4096 else 0, 8192)`.
- **Cumulative continuity**: Every plan satisfies `event_sequence_start == prior_summarized_through + 1` (zero gaps, zero overlaps).
- **Verbatim opening protection**: When `opening_requires_verbatim` is true, `event_sequence_end < opening_event_sequence` is strictly enforced so the active turn's opening input is never summarized away.
- **Atomic tool-group integrity**: Every `(tool_call, tool_result...)` sequence forms an `AtomicGroup { start_seq, end_seq }`. Any candidate cut point satisfying `start_seq <= end < end_seq` is rejected so compaction never produces an orphaned tool call or dangling tool result.
- These invariants are formally proved in [`formal/proof_06_compaction.smt2`](./formal-verification-and-evidence.md#proof-6--context-compaction-boundaries-formalproof_06_compactionsmt2-5-theorems).

### Race-Free SSE Replay (`crates/cobordum-http/src/sse.rs`)

`stream_agent_events` guarantees zero missed events and zero duplicates during reconnect or live fan-out:

1. **Subscribe first, replay second**: Subscribes to `event_bus.subscribe_agent_stream(sub_id)` **before** querying SQL. Root-agent streams subscribe on `root_agent_id` (receiving root + descendant fan-out), whereas direct subagent streams subscribe strictly on `aid` so sibling or root deltas never leak across streams.
2. **Paginated durable replay**: Reads all events strictly after `after_sequence` (query param or HTTP `Last-Event-ID` header) in pages of `REPLAY_PAGE_SIZE = 500` until a short page is returned.
3. **Per-agent deduplication watermark**: Tracks `last_replayed_by_agent: BTreeMap<PublicId, i64>` independently per `agent_id` so subagent sequences `1..N` are never erroneously dropped when the root agent's sequence has already advanced past `N`.
4. **Proxy-safe framing & liveness**: Emits a `KeepAlive` `"heartbeat"` comment every **10 seconds**, sets `Cache-Control: no-cache, no-transform` and `X-Accel-Buffering: no`, and tracks open streams via an RAII `SseGaugeGuard` Prometheus gauge.

---

## 6. Outbound `cobordum-daemon` WebSocket Protocol

Remote machines connect **outbound** to `GET /api/v1/daemon/runtimes/{runtimeID}/socket` using a `MachineDaemon` bearer token (`cobordum_daemon_v1_...` or `provider-injected` + `X-Cobordum-Machine-Token`), requiring zero inbound firewall ports or SSH keys.

### Transport Limits & Local IPC

| Parameter / Component | Exact Implementation Value / Behavior |
|---|---|
| Max WebSocket frame size | `DAEMON_MAX_MESSAGE_BYTES = 1_048_576` (1 MiB), enforced on both `WebSocketUpgrade::max_message_size` and daemon parser. |
| Max file upload size | `DAEMON_MAX_FILE_UPLOAD_BYTES = 10 * 1024 * 1024` (10 MiB). |
| Max file download size | `DAEMON_MAX_FILE_DOWNLOAD_BYTES = 48 * 1024 * 1024` (48 MiB). |
| Process output buffer cap | `MAX_DAEMON_OUTPUT_BYTES = 1_048_576` (1 MiB on daemon, draining to EOF); `MAX_PROCESS_OUTPUT_BUFFER_BYTES = 2 * 1024 * 1024` (2 MiB on server `ProcessRecord`). |
| Heartbeat & reconnect | `DEFAULT_HEARTBEAT_INTERVAL_MS = 10_000` (10s) with `HeartbeatAck` staleness detection; exponential reconnect backoff `1s..=30s`; dedicated non-blocking WS writer task (`WS_OUTBOX_CAPACITY = 256`, `WS_SEND_TIMEOUT_SECS = 15`). |
| Local state & IPC socket | `~/.cobordum-daemon` (`0o700` dir, atomic `0o600` config + PID file) and Unix domain socket `<state_dir>/daemon.sock` (`MAX_CONCURRENT_IPC_CONNS = 32`, `IPC_READ_TIMEOUT_SECS = 10`, `IPC_CALL_TIMEOUT_SECS = 120`) for `cobordum-daemon call <tool> [input]`. |
| Server session hub | `DaemonWsHub` (`DashMap<PublicId, UnboundedSender<DaemonWsMessage>>` + `by_machine` index) bridged into `AgentRuntimeService` via `GlobalDaemonWsDispatch` (`DaemonDispatchPort`). Prevents stale disconnects from clobbering newer reconnected runtimes via both in-memory `remove_if` and durable `active_runtime_id` checks. |

### Complete 18-Message Wire Protocol (`DaemonWsMessage`)

All frames use tagged JSON `{"type": "<snake_case>", "payload": {...}}` (`crates/cobordum-domain/src/machine.rs`):

| Direction | Message Types | Purpose |
|---|---|---|
| **Daemon → Server** | `heartbeat`, `process_accept`, `action_accept`, `report`, `skill_report`, `tool_call_report`, `runtime_ended` | Liveness/platform reporting, accepting offered processes/actions, streaming process output/exit status, reporting skill installs and programmatic tool call states, graceful runtime teardown. |
| **Server → Daemon** | `heartbeat_ack`, `process_offer`, `process_accept_ack`, `process_terminate`, `action_offer`, `action_accept_ack`, `report_ack`, `skill_offer`, `tool_call_offer`, `tool_call_cancel` | Heartbeat pacing, dispatching shell execution (with optional PQC-signed `execution_grant`), terminating processes, offering interactive PTY writes / file transfers, acknowledging reports (`committed`/`rejected`), pushing signed skill bundles, and handling programmatic tool calls. |
| **Bidirectional** | `error` | Protocol, validation, ownership, or execution errors scoped to optional `process_id` / `process_action_id`. |

> [!NOTE]
> **Implementation Transparency — Current `run_command` & `ActionOffer` Dispatch**
>
> In the current implementation across `AgentRuntimeService` (`crates/cobordum-app/src/agent_runtime_service.rs`) and `cobordum-daemon` (`crates/cobordum-daemon/src/main.rs`):
> - **Server-side WS dispatch**: `write_process` dispatches `DaemonWsMessage::ActionOffer` (`action_kind: "write"`), `stop_process` dispatches `DaemonWsMessage::ProcessTerminate`, and `storage_upload` / `storage_download` dispatch `DaemonWsMessage::ActionOffer` (`action_kind: "storage_upload"` / `"storage_download"`) through `DaemonDispatchPort` (`GlobalDaemonWsDispatch`) whenever the target machine has an active daemon WebSocket session.
> - **Daemon-side handler coverage**: `crates/cobordum-daemon/src/main.rs` currently handles `ProcessOffer`, `ProcessTerminate`, `SkillOffer`, `ToolCallOffer`/`ToolCallReport`, and `ActionOffer` kinds `"write_stdin" | "stdin"` and `"stop" | "kill" | "terminate" | "signal"`. It currently returns `unsupported action_kind` for `"write"`, `"storage_upload"`, and `"storage_download"`.
> - **Programmatic tool calls**: `cobordum-daemon call <tool> [input]` sends `ToolCallOffer` / receives `ToolCallReport` over the daemon's local Unix IPC (`daemon.sock`) ↔ WebSocket bridge, enforced identically through the permission lattice (`ToolCallCaller::Program`).
> - **`run_command`**: Currently executes via `LocalExecPort` (`TokioLocalExecAdapter::run_command_with_cwd`) gated strictly by `AppConfig::allow_local_host_exec` (default `false` in production; must be explicitly enabled with `--allow-local-exec` or `COBORDUM_ALLOW_LOCAL_HOST_EXEC=1`), rather than dispatching a `ProcessOffer` over `DaemonWsHub`. The full `ProcessOffer` → `ProcessAccept` → `Report` / PQC `BrokerPqcVerifier` execution pipeline is already implemented and tested on both `cobordum-daemon` and `cobordum-http/src/daemon_ws.rs`, ready to be wired as the default remote `run_command` transport.
