use crate::public_id::PublicId;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const DAEMON_MAX_MESSAGE_BYTES: usize = 1_048_576;
pub const DAEMON_MAX_FILE_UPLOAD_BYTES: usize = 10 * 1024 * 1024;
pub const DAEMON_MAX_FILE_DOWNLOAD_BYTES: usize = 48 * 1024 * 1024;

/// Exact 14 Cobordum machine pool sandbox providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxProviderKind {
    Agent37,
    Arker,
    Blaxel,
    Boxd,
    Createos,
    Daytona,
    Docker,
    E2b,
    Freestyle,
    Modal,
    Novita,
    Superserve,
    Tenki,
    Unikraft,
}

impl SandboxProviderKind {
    pub const ALL: [Self; 14] = [
        Self::Agent37,
        Self::Arker,
        Self::Blaxel,
        Self::Boxd,
        Self::Createos,
        Self::Daytona,
        Self::Docker,
        Self::E2b,
        Self::Freestyle,
        Self::Modal,
        Self::Novita,
        Self::Superserve,
        Self::Tenki,
        Self::Unikraft,
    ];

    pub const fn supports_sleep_wake(self) -> bool {
        matches!(
            self,
            Self::Arker
                | Self::Blaxel
                | Self::Boxd
                | Self::Createos
                | Self::Freestyle
                | Self::Unikraft
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachinePool {
    pub id: PublicId,
    pub org_id: PublicId,
    pub name: String,
    pub provider: SandboxProviderKind,
    pub provider_config: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_auth_secret_id: Option<PublicId>,
    pub default_cpu: Option<u32>,
    pub default_memory_mb: Option<u32>,
    pub max_cpu: Option<u32>,
    pub max_memory_mb: Option<u32>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MachineKind {
    Byo,
    Pool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MachineStatus {
    Provisioning,
    Online,
    Offline,
    Sleeping,
    Deleting,
    Deleted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Machine {
    pub id: PublicId,
    pub org_id: PublicId,
    pub name: String,
    pub kind: MachineKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub machine_pool_id: Option<PublicId>,
    pub status: MachineStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_resource_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sandbox_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_platform: Option<serde_json::Value>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessState {
    Queued,
    Starting,
    Running,
    Exited,
    Failed,
    Killed,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessRecord {
    pub id: PublicId,
    pub org_id: PublicId,
    pub project_id: PublicId,
    pub agent_id: PublicId,
    pub machine_id: PublicId,
    pub state: ProcessState,
    pub command: String,
    pub cwd: Option<String>,
    pub exit_code: Option<i32>,
    pub output_buffer: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Exact 18 Cobordum daemon WebSocket wire message types (`{"type": "...", "payload": {...}}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload", rename_all = "snake_case")]
pub enum DaemonWsMessage {
    Heartbeat {
        daemon_instance_id: Uuid,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        observed_platform: Option<serde_json::Value>,
    },
    HeartbeatAck {
        next_heartbeat_after_ms: u64,
    },
    ProcessOffer {
        process_id: PublicId,
        execution_spec: serde_json::Value,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        env: Option<serde_json::Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wait_ms: Option<u64>,
        timeout_seconds: u64,
        /// Optional PQC-signed ExecutionGrant when DualSandbox mode is enabled.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        execution_grant: Option<serde_json::Value>,
    },
    ProcessAccept {
        process_id: PublicId,
    },
    ProcessAcceptAck {
        process_id: PublicId,
    },
    ProcessTerminate {
        process_id: PublicId,
    },
    ActionOffer {
        process_id: PublicId,
        process_action_id: PublicId,
        action_kind: String,
        seq: i64,
        payload: serde_json::Value,
    },
    ActionAccept {
        process_id: PublicId,
        process_action_id: PublicId,
    },
    ActionAcceptAck {
        process_id: PublicId,
        process_action_id: PublicId,
        process_state: ProcessState,
        default_output_cursor: u64,
    },
    Report {
        report_id: Uuid,
        event: serde_json::Value,
    },
    ReportAck {
        ack_status: String,
        report_id: Uuid,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error_code: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    SkillOffer {
        request_id: Uuid,
        skill_id: PublicId,
        revision_id: PublicId,
        download_token: String,
        download_expires_at: DateTime<Utc>,
        digest: String,
    },
    SkillReport {
        request_id: Uuid,
        skill_id: PublicId,
        state: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error_code: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    ToolCallOffer {
        process_id: PublicId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        offer_id: Option<Uuid>,
        key: String,
        name: String,
        input: serde_json::Value,
    },
    ToolCallReport {
        process_id: PublicId,
        key: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tool_call_id: Option<PublicId>,
        state: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        outcome: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        content: Option<serde_json::Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error_code: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    ToolCallCancel {
        process_id: PublicId,
        key: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        offer_id: Option<Uuid>,
    },
    Error {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error_code: Option<String>,
        error: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        process_id: Option<PublicId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        process_action_id: Option<PublicId>,
    },
    RuntimeEnded {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error_code: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
}

/// Deterministic machine allocation name for idempotent sandbox provisioning.
pub fn machine_allocation_name(installation_id: Uuid, machine_id: Uuid) -> String {
    let v5 = Uuid::new_v5(&installation_id, machine_id.as_bytes());
    format!("cobordum-mch-{}", crate::public_id::encode_base32_uuid(v5))
}
