# System Architecture

This document describes Cobordum's internal Hexagonal Rust workspace layout, minimal-infrastructure storage and pub/sub architecture, deterministic agent execution scheduler, context compaction engine, race-free SSE replay pipeline, and outbound `cobordum-daemon` WebSocket protocol.

For operational guides and related design documents, see:
- [Documentation Index](../README.md) · [Project Overview](../../README.md)
- [Getting Started](../getting-started.md) · [Multiple Installations, Tenants & Machines](../multi-installation.md) · [Building Software Factories](../software-factories.md)
- [Security & Dual-Sandbox Design](./security-and-dual-sandbox.md) · [Formal Verification & CI/CD Evidence](./formal-verification-and-evidence.md)

---

## 1. Strict Hexagonal Workspace Layout

Cobordum is structured as a 7-crate Rust 2024 workspace (MSRV `1.94`) with `unsafe_code = "forbid"` enforced across every crate via `[workspace.lints.rust]`. Dependencies point strictly inward toward `cobordum-domain`; outer driving and driven adapters communicate exclusively through segregated port traits in `cobordum-ports`.

```mermaid
flowchart TB
    subgraph Driving["Driving Adapters & Composition Roots"]
        CLI["cobordum-cli<br/>(13 subcommands including serve, api, worker, llm-worker,<br/>exec-worker, maintenance, migrate, audit-verify,<br/>validate, run, swarm, eval, factory)"]
        HTTP["cobordum-http (Axum 0.8)<br/>Public :8000 (231 OpenAPI operations, SSE, WS, /mcp 75 tools)<br/>Isolated :9090 (/metrics, /healthz, /readyz)"]
        DAEMON["cobordum-daemon<br/>(Outbound WS client, PQC grant verifier,<br/>ProcessSupervisor, Unix IPC daemon.sock)"]
    end

    subgraph Core["Hexagonal Core"]
        APP["cobordum-app<br/>(9 application services and AppDeps)"]
        PORTS["cobordum-ports<br/>(12 Segregated Port Modules, zero infra deps)"]
        DOMAIN["cobordum-domain<br/>(Pure core: zero async/HTTP/SQL/FS deps,<br/>49 PublicId prefixes, 33 built-in tools)"]
    end

    subgraph Driven["Driven Adapters (cobordum-adapters)"]
        SQL["UnifiedSqlStore<br/>(SQLite WAL / PostgreSQL 17, 9 tables)"]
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
| `cobordum-domain` | Domain Core | Pure Rust types, validation, state machines, and cryptographic domain contracts. **Zero** async runtime (`tokio`), HTTP, SQL, or filesystem dependencies (enforced automatically in CI by `hexagonal_domain_purity`). Defines all **49** `IdKind` / `PublicId` prefixes, **33** static built-in tools (`builtin_tool_catalog`), `SelectNext` scheduler, `plan_compaction`, `SandboxContract`, RBAC `action_implies` DAG, `GuardrailPolicy`, `SsrfPolicy`, `AuditEntry`, `BearerTokenKind`, and `DaemonWsMessage`. |
| `cobordum-ports` | Port Interfaces | 12 SOLID-segregated async/sync port modules (`clock`, `crypto`, `event_bus`, `factory_tree`, `machine_provider`, `mcp`, `model_provider`, `observability`, `rate_limit`, `sandbox_zone`, `storage`, `web_access`). Depends only on `cobordum-domain`, `async-trait`, `futures`, `bytes`, `chrono`, `uuid`, and `serde`. |
| `cobordum-app` | Application Core | Orchestrates domain logic through `AppDeps` (`Arc<dyn ...Port>`). The nine services are `AgentRuntimeService`, `AuditService`, `AuthOrgService`, `ContractBrokerService`, `EvalLearningService`, `OpenFactoryService`, `PlatformService`, `SecretSkillMemoryService` and `SwarmService`. |
| `cobordum-adapters` | Driven Adapters | Concrete infrastructure implementations: `UnifiedSqlStore`, `InMemoryEventBus`, `PostgresNotifyEventBus`, `InMemoryGcraRateLimiter`, `HybridPqcSigner`, `HybridPqcKem`, `Aes256GcmEnvelopeCrypto`, `Argon2idPasswordHasher`, `SsrfValidatingResolver` / `PortScopedSsrfResolver`, `ReqwestModelProvider` (4 API formats: `openai-responses`, `openai-chat-completions`, `anthropic-messages`, `ollama-native`; 3 variants: `default`, `openrouter`, `bedrock`), `UnifiedMachinePoolProvider` (14 providers), `TokioLocalExecAdapter`, `StreamableHttpMcpClient`, `HttpWebAccessAdapter`, `PrometheusMetrics`, `ConsoleEmailAdapter` / `HttpEmailAdapter`, and `HttpOutboundDeliveryAdapter`. |
| `cobordum-http` | Driving Adapter | Axum 0.8 HTTP/SSE/WebSocket/MCP server. Depends strictly on `cobordum-domain`, `cobordum-ports`, and `cobordum-app` (never on `cobordum-adapters`). Serves two isolated routers: `build_router` on `:8000` (156 paths / **231** OpenAPI 3.1.2 operations, SSE streaming, daemon WS, `/mcp` JSON-RPC 2.0 with **75** tools, and `/api/openapi.yaml`) and `build_metrics_router` on `:9090` (`/metrics`, `/healthz`, `/readyz`) so Prometheus scrapes and kubelet probes are isolated from public ingress and never pollute API SLO counters. |
| `cobordum-cli` | Composition Root | Single `cobordum` binary wiring ports to adapters according to `RuntimeRole` across **13** subcommands (`serve`, `api`, `worker`, `llm-worker`, `exec-worker`, `maintenance`, `migrate`, `audit-verify`, `validate`, `run`, `swarm`, `eval`, `factory`). |
| `cobordum-daemon` | Outbound Host Agent | Standalone `cobordum-daemon` binary (**7** subcommands: `install`, `start`/`run`, `stop`, `restart`, `status`, `uninstall`, `call`). Connects outbound over HTTPS + WebSocket with zero inbound ports, verifies PQC `ExecutionGrant`s, supervises processes, and exposes a bounded local Unix IPC socket (`daemon.sock`). |

### Canonical Public Identifiers (`PublicId`)

Every externally visible entity uses a strongly typed `PublicId` formatted as `<prefix>_<26-char lowercase RFC 4648 base32 UUIDv7>` (`crates/cobordum-domain/src/public_id.rs`). Decoding enforces exact length (26), lowercase RFC 4648 base32 alphabet (`a-z`, `2-7`), non-nil UUID, and canonical round-trip equality (zero trailing padding bits).

All **49** unique `IdKind` prefixes are verified for collision freedom in unit and property tests:

`org`, `inst`, `usr`, `actr`, `proj`, `agt`, `acfg`, `aprf`, `cron`, `whk`, `bdg`, `otx`, `itg`, `ipc`, `isub`, `itgt`, `pat`, `evt`, `ain`, `amb`, `trn`, `int`, `mcc`, `ccp`, `tcl`, `mpo`, `mch`, `mdt`, `drt`, `pmg`, `pmpg`, `prc`, `pac`, `art`, `oinv`, `sec`, `sgr`, `mpc`, `mdl`, `mrev`, `pmog`, `mst`, `skl`, `skr`, `skg`, `oak`, `moaf`, `ioaf`, `frun`.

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

### SQL tables

| Table | Primary Key | Key Columns & Indexes | Purpose |
|---|---|---|---|
| `resources` | `(kind, id)` | `org_id`, `project_id`, `parent_id`, `name`, `state`, `payload` (JSON `TEXT`), `created_at`, `updated_at`, `deleted_at`. Indexes: `idx_resources_org`, `idx_resources_proj`, `idx_resources_parent`, `idx_resources_kind_state`, `idx_resources_name`, `idx_resources_live_name`, and partial indexes for usage windows and external actors. | Stores platform entities, configurations, turn receipts, factory runs, tool calls, processes, secret envelopes and sandbox grants. A state transition compares the current live state and atomically updates the row, its payload and the timestamp. |
| `agent_events` | `(agent_id, sequence)` | `turn_id`, `event_kind`, `payload`, `created_at`. Indexes: `idx_agent_events_turn`, and the partial `idx_agent_context_checkpoint`. | Append-only per-agent monotonic event log powering execution replay, SSE resume, and context reconstruction. |
| `agent_event_stream` | `(root_agent_id, tree_position)` | Unique `(agent_id, sequence)`. | Gives a root agent and its descendants one durable event order for stream resumption. |
| `agent_runtime_locks` | `agent_id` | `lock_id`, `worker_id`, `lease_expires_at`, `cancel_requested_at`. | Exclusive execution leases and cooperative cancellation. The runtime requests a 90-second lease and renews it every 30 seconds while it owns the turn. A failed or stalled renewal is retried until the last confirmed lease expires. A refused renewal ends the turn at once. |
| `blobs` | `key` | `digest`, `content` (`BLOB` / `BYTEA`), `created_at`. | Immutable artifact bytes and skill archives. The transaction that publishes a reference also writes its blob. Readers verify the stored digest. |
| `memory_files` | `(store_id, path)` | `content` (`BLOB` / `BYTEA`), `size_bytes`, `digest`, `updated_at`. | Virtual shared memory filesystem (`/memory/<store>/...`) eliminating RWX PVCs across pods. |
| `audit_entries` | `sequence` | `org_id`, `project_id`, `actor_id`, `category`, `action`, `resource_id`, `outcome`, `trace_id`, `sandbox_zone`, `details`, `occurred_at`, `prev_hash`, `entry_hash`. Index: `idx_audit_org(org_id, sequence)`. | Append-only SHA3-256 hash-chained tamper-evident security audit ledger. |
| `audit_checkpoints` | `sequence` | `tip_hash`, `signed_at`, `signer_key_id`, `hybrid_signature_b64`. | Hybrid `Ed25519+ML-DSA-65` signed audit chain tip checkpoints. |
| `maintenance_leases` | `lease_key` | `holder_id`, `expires_at`. | Elects a leader for maintenance on SQLite and PostgreSQL. |

[ResourceWritePort](../../crates/cobordum-ports/src/storage.rs) groups related changes in one SQL transaction. For example, a paused [factory](../open-factory-spec.md#resuming-a-human-gate) stores a versioned continuation with its open interaction. A resume transaction locks the participating agents, compares the saved revision and scope, and publishes the decision, new owner and audit entry together. This claim has no timeout. The owner might have issued an external request before a crash, so retries read the run status and never automatically reassign a running claim.

### Leader Election (`maintenance_leases`, 30-Second TTL)

A cycle first serves work with a deadline: expired leases, crons, scheduled inputs and delivery retries. While it then contacts machine providers, it repeats that work every 5 seconds, so a provider that hangs cannot delay other organizations. After one slow failed status request, the other machines of that pool wait for the next cycle.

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
- Long cycles renew the lease every 10 seconds. If the leader stops renewing, another replica can take over on its next successful poll after expiry. Takeover time depends on the polling interval and database availability.

---

## 4. Zero-Redis Pub/Sub & Rate Limiting

### Event Bus (`crates/cobordum-adapters/src/event_bus.rs`)

Cobordum automatically selects its `EventBusPort` implementation at startup from `store.pg_pool()`:

1. **`InMemoryEventBus` (SQLite / Single-Node)**:
   - Uses a `DashMap<PublicId, broadcast::Sender<SseStreamEvent>>` for agent streams and a `broadcast::Sender<WorkerControlSignal>` for worker control signals (`CHANNEL_CAPACITY = 512`).
   - Idle agent channels with `receiver_count() == 0` are pruned lazily on publish and proactively whenever active channel count exceeds `PRUNE_IDLE_CHANNELS_THRESHOLD = 256`, preventing unbounded memory growth.
   - A lagged receiver logs a warning. SSE streams recover durable rows from SQL when they observe a gap or reach the next ten-second refresh. Ephemeral previews and tool updates can be lost.

2. **`PostgresNotifyEventBus` (PostgreSQL / Multi-Pod Kubernetes)**:
   - Wraps a local `InMemoryEventBus` plus a persistent background `PgListener` task listening on two channels:
     - `cobordum_agent_events` — live SSE events (`PgStreamEnvelope` or `PgReplayWakeupEnvelope`)
     - `cobordum_worker_control` — worker wake/cancel signals (`PgControlEnvelope`)
   - **Zero-echo deduplication**: Every instance tags outbound envelopes with its random `origin_instance_id: Uuid`. Local subscribers are notified immediately in memory; the background `PgListener` drops self-originated notifications so each event is delivered once locally and once on every remote pod.
   - **8 KiB PostgreSQL `NOTIFY` payload guard (`PG_NOTIFY_SAFE_MAX_BYTES = 7500`)**: If the serialized `PgStreamEnvelope` is `>= 7500` bytes, `publish_agent_stream` instead emits a compact `PgReplayWakeupEnvelope` containing `{ origin_instance_id, stream_agent_id, event_agent_id, sequence }`. Remote listeners fetch the full row from `agent_events(agent_id = event_agent_id, sequence = sequence)` and fan it out to local subscribers keyed by `stream_agent_id` (preserving root-agent fan-out for descendant subagents). A `tool_call_update` has no stored row, so remote pods receive an oversized one without its `input`. Oversized model previews stay local.

### GCRA Rate Limiter (`crates/cobordum-adapters/src/rate_limit.rs`)

`InMemoryGcraRateLimiter` implements the Generic Cell Rate Algorithm (Theoretical Arrival Time per bucket key in a `DashMap<String, Instant>`):

- **Throttled eviction (`EVICTION_THRESHOLD = 4096`)**: Expired TAT entries (`*tat <= now`) are swept via an atomic CAS on `last_evict_sec` at most once per second, avoiding O(N) scans per request.
- **Hard memory cap (`MAX_BUCKETS = 65_536`)**: Protects control-plane pods against key-spray DoS; if eviction cannot free a slot for a brand-new bucket key, the request is rejected with `retry_after_seconds: 1` while existing keys continue operating normally.
- **Overflow-safe duration math**: Computed emission and burst intervals are clamped to `MAX_SAFE_DURATION_SECS` (1 year) and added/subtracted via `checked_add` / `checked_sub` so extreme limit/window/burst inputs can never panic.
- Applied per authenticated principal on HTTP routes (`AuthPrincipal`: read bucket `100_000/hr`, write bucket `50_000/hr`, burst `1000`).

---

## 5. Agent Execution Engine

### `SelectNext` Priority Scheduler (`crates/cobordum-domain/src/execution.rs`)

The domain model defines `select_next(view: &ExecutionView, now: DateTime<Utc>) -> DomainResult<SelectionResult>` to specify scheduler priorities. The [worker](../../crates/cobordum-cli/src/worker.rs) discovers runnable agents from paginated SQL queues and calls `next_runnable_input`. The [turn runner](../../crates/cobordum-app/src/agent_runtime_service/turn_lease.rs) coordinates the lease and claim. The following diagram describes the pure domain model. Its `validate_view` function checks these structural invariants.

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

A worker checks the exact lease generation before it commits a queue claim. The claim, any increase to the agent’s taint level and the sanitized input event commit together. A guardrail denial consumes the input without adding it to model history. A denied opening message fails its turn. A denied steering message is recorded in the audit log and the running turn continues. A canceled owner can close its interrupted turn, but cannot publish a context checkpoint or start another provider attempt.

Steering joins the current turn at a model boundary after all earlier tool results are durable. Before each transient retry, the worker takes one more snapshot of pending steering inputs. If it admits any, it rebuilds history from the event log, refits the request to the same remaining token allowance and rechecks dispatch policy. Ordinary queued messages wait for the next turn. No retry performs the preceding tools again.

The live turn runner makes at most two retries per model operation. Connection failures and transient response statuses (408, 429, 500, 502 to 504 and 529) use deterministic exponential backoff with FNV-1a jitter from 80% to 120%. A numeric `Retry-After` sets a lower bound. For a delay longer than 30 seconds the runner returns the error and retry hint to the caller. It never automatically retries an incomplete stream or malformed model output. An explicit `overloaded_error` event inside a stream counts as HTTP 529. Queue limits are `MAX_PENDING_AGENT_CONTENT_INPUTS = 50`, `MAX_SCHEDULED_AGENT_CONTENT_INPUTS = 25` and `MAX_SELF_SCHEDULED_CRONS = 32`.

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
- Maintenance marks a `Running` tool as failed when its row is more than 30 minutes old, the time limit that the call asked for has passed and the agent has no active runtime lock. It records `INTERRUPTED_TOOL_MESSAGE` to indicate that the external outcome is unknown. A stale tool never returns to the ready queue.
- Maintenance closes an active agent's `Running` turn once no runtime lock covers it, usually within about 90 seconds of a worker crash. It takes the lease first, so it cannot race a live worker. Open calls and interactions are canceled, the agent becomes `Idle` and queued input can run. The cycle report counts these turns in `closed_abandoned_turns`.
- [The execution model](./formal-verification-and-evidence.md) checks selection priorities and state transitions. [The grant model](../../review/formal/execution_grants.smt2) separately checks single claims and atomic publication under transactional assumptions. Neither model proves delivery of an external effect.

### Context Compaction Boundaries (`crates/cobordum-domain/src/compaction.rs`)

When conversation history approaches a model's context limit, `plan_compaction` selects a safe prefix `[event_sequence_start, event_sequence_end]` for summarization:

- The **text estimate** counts each CJK character as one token and rounds the remaining byte count up to a multiple of four bytes per token. The safety margin is 5% of the context window, capped at 8,192 tokens, with a 1,024-token floor for windows of at least 4,096 tokens. The recent tail target is a quarter of the usable input up to 20,000 tokens. The image and document constants are available to callers. The text estimator does not apply them.
- **Cumulative continuity**: Every plan satisfies `event_sequence_start == prior_summarized_through + 1` (zero gaps, zero overlaps).
- **Verbatim opening protection**: When `opening_requires_verbatim` is true, `event_sequence_end < opening_event_sequence` is strictly enforced so the active turn's opening input is never summarized away.
- **Atomic tool-group integrity**: Every `(tool_call, tool_result...)` sequence forms an `AtomicGroup { start_seq, end_seq }`. Any candidate cut point satisfying `start_seq <= end < end_seq` is rejected so compaction never produces an orphaned tool call or dangling tool result.
- These invariants are formally proved in [`formal/proof_06_compaction.smt2`](./formal-verification-and-evidence.md#proof-6--context-compaction-boundaries-formalproof_06_compactionsmt2-5-theorems).

### SSE Replay (`crates/cobordum-http/src/sse.rs`)

1. The handler subscribes to live notifications before reading SQL. A root subscription includes descendants. A direct subagent subscription only follows that agent.
2. The store appends the event and its tree position in one transaction. Each owner has its own JSON `sequence`. The durable SSE `id` is the tree position on a root stream and the owner's sequence on a direct stream. Pass this `id` back as `Last-Event-ID` or `after_sequence`. If both are present the larger value wins.
3. The handler reads at most 500 replay rows at a time, skips already delivered events and checks SQL on gaps and every ten seconds. An error after streaming starts sends a final `error` frame. Only durable frames advance the cursor.
4. The response sends heartbeat comments every ten seconds of inactivity and sets `Cache-Control: no-cache, no-transform` and `X-Accel-Buffering: no`. Dropping the stream decrements its active-stream gauge.

Stop old writers before running `cobordum migrate`. Ordinary startup builds the tree index when it is empty. The explicit migration also scans for events that a legacy writer committed after indexing began. New writers refuse to append to an owner whose latest event lacks a tree position.

Migration preserves issued tree positions and appends missing events after each tree's last position. It keeps each owner's sequence order even across clock changes, using the latest timestamp seen so far for that owner and breaking ties by owner ID and sequence. If an event lacks a position but a later event of that owner already has one, migration reports an interior gap and rolls back. Appending that event would reverse owner order. Earlier releases emitted overlapping IDs on mixed root streams. Replay those streams from zero once on upgrade and deduplicate by the event's JSON `id`.

---

## 6. Outbound `cobordum-daemon` WebSocket Protocol

Remote machines connect **outbound** to `GET /api/v1/daemon/runtimes/{runtimeID}/socket` using a `MachineDaemon` bearer token (`cobordum_daemon_v1_...` or `provider-injected` + `X-Cobordum-Machine-Token`), requiring zero inbound firewall ports or SSH keys.

### Transport Limits & Local IPC

| Parameter / Component | Exact Implementation Value / Behavior |
|---|---|
| Max WebSocket frame size | `DAEMON_MAX_MESSAGE_BYTES = 1_048_576` (1 MiB), enforced on both `WebSocketUpgrade::max_message_size` and daemon parser. |
| Max file upload size | `DAEMON_MAX_FILE_UPLOAD_BYTES = 10 * 1024 * 1024` (10 MiB). |
| Max file download size | `DAEMON_MAX_FILE_DOWNLOAD_BYTES = 48 * 1024 * 1024` (48 MiB). |
| Process output buffer cap | `MAX_DAEMON_OUTPUT_BYTES = 1_048_576` (1 MiB on daemon, draining to EOF or until 2s after the command exits); `MAX_PROCESS_OUTPUT_BUFFER_BYTES = 2 * 1024 * 1024` (2 MiB on server `ProcessRecord`). |
| Heartbeat & reconnect | `DEFAULT_HEARTBEAT_INTERVAL_MS = 10_000` (10s) with `HeartbeatAck` staleness detection; exponential reconnect backoff `1s..=30s`; 30s WebSocket handshake timeout; dedicated non-blocking WS writer task (`WS_OUTBOX_CAPACITY = 256`, `WS_SEND_TIMEOUT_SECS = 15`). |
| Local state & IPC socket | `~/.cobordum-daemon` (`0o700` dir, atomic `0o600` config + `daemon.lock` + PID file) and Unix domain socket `<state_dir>/daemon.sock` (`MAX_CONCURRENT_IPC_CONNS = 32`, `IPC_READ_TIMEOUT_SECS = 10`, `IPC_CALL_TIMEOUT_SECS = 120`) for `cobordum-daemon call <tool> [input]`. |
| Server session hub | `DaemonWsHub` (`DashMap<PublicId, Sender<DaemonWsMessage>>` + `by_machine` index) bridged into `AgentRuntimeService` via `GlobalDaemonWsDispatch` (`DaemonDispatchPort`). Prevents stale disconnects from clobbering newer reconnected runtimes via both in-memory `remove_if` and durable `active_runtime_id` checks. |

### Complete 18-Message Wire Protocol (`DaemonWsMessage`)

All frames use tagged JSON `{"type": "<snake_case>", "payload": {...}}` (`crates/cobordum-domain/src/machine.rs`):

| Direction | Message Types | Purpose |
|---|---|---|
| **Daemon → Server** | `heartbeat`, `process_accept`, `action_accept`, `report`, `skill_report`, `tool_call_report`, `runtime_ended` | Liveness/platform reporting, accepting offered processes/actions, reporting process output and exit status, reporting skill installs and programmatic tool call states, graceful runtime teardown. |
| **Server → Daemon** | `heartbeat_ack`, `process_offer`, `process_accept_ack`, `process_terminate`, `action_offer`, `action_accept_ack`, `report_ack`, `skill_offer`, `tool_call_offer`, `tool_call_cancel` | Heartbeat pacing, dispatching shell execution (with optional PQC-signed `execution_grant`), terminating processes, offering pipe input and process controls, acknowledging reports (`committed`/`rejected`), pushing signed skill bundles, and handling programmatic tool calls. |
| **Bidirectional** | `error` | Protocol, validation, ownership, or execution errors scoped to optional `process_id` / `process_action_id`. |

### Command execution and process outcomes

The [agent process dispatcher](../../crates/cobordum-app/src/agent_runtime_service/processes.rs) resolves an explicit `machine_id` or the only online machine allowed by the agent's sources and active project grants. It records a queued process against the current runtime before sending a `ProcessOffer`. Dual sandbox execution requires an explicit machine ID matching the approved intent. The worker does not need to share the API process that owns the WebSocket. The [daemon relay](../../crates/cobordum-app/src/agent_runtime_service/daemon_relay.rs) stores a sealed message for that exact runtime and wakes the socket owner, which claims it before sending. If nobody claims it within five seconds, the sender withdraws it and the request fails without running anything. A message is never sent twice or rerouted to a replacement session. A missing connection, invalid target or disabled grant fails the request. Host execution requires both an untargeted request without machine sources and an explicit `--allow-local-exec` or `COBORDUM_ALLOW_LOCAL_HOST_EXEC=1` opt-in.

Provisioning and bootstrap share a durable installation ID. Runtime registration and WebSocket authentication must use the same daemon token. Revoking that token closes its lease, marks live work unknown, and leaves other valid credentials available for a new registration.

The [daemon supervisor](../../crates/cobordum-daemon/src/supervisor.rs) accepts a command after the child starts, drains stdout and stderr, and reports a bounded result after waiting for the child. `write_process` sends `write_stdin`. `stop_process` sends `interrupt` on Unix or `terminate`. The control result is correlated by action ID and sequence. A process exit requires a separate report. A disconnected or expired lease can leave the outcome `unknown`.

The [report handler](../../crates/cobordum-http/src/daemon_ws/process_reports.rs) checks the active runtime, machine and process ownership and commits the report receipt and state change together. A repeated report cannot append the same bytes twice. Terminal processes cannot reopen, so maintenance can remove their receipts after 14 days. Starting work and approving sleep both lock the machine's runtime pointer.

The daemon supports pipe I/O. PTY requests, `storage_upload`, `storage_download` and daemon-originated programmatic tool execution return explicit errors. The Unix IPC bridge can send a `ToolCallOffer` and receive the error response. Process-scoped HTTP artifact endpoints remain available.

### Provider lifecycle

Quota admission reserves a `provisioning` machine under project and pool locks. The controller releases those locks for the provider call and rechecks the grant before publishing the machine, daemon credential and machine grant together. The machine is `offline` until daemon registration. Deletion retains the provider resource ID until the provider confirms removal or reports it already absent. Maintenance retries pending cleanup. If a Docker create request ends without a usable response, the machine becomes `deleting` with the reason `provision_unconfirmed`. Maintenance removes the container by its assigned name once five minutes have passed since the reservation. It does the same for a Docker reservation that is still `provisioning` after 15 minutes. Quota stays reserved until removal is confirmed. A pool with dependent machines cannot be deleted or redirected to a different provider account.
