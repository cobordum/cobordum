mod policy;
pub use policy::*;

use crate::public_id::PublicId;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const DAEMON_MAX_MESSAGE_BYTES: usize = 1_048_576;
pub const DAEMON_MAX_FILE_UPLOAD_BYTES: usize = 10 * 1024 * 1024;
pub const DAEMON_MAX_FILE_DOWNLOAD_BYTES: usize = 48 * 1024 * 1024;
pub const DAEMON_LEASE_SECONDS: i64 = 120;
pub const DAEMON_HEARTBEAT_MS: u64 = 10_000;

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

    /// The provider accepts the name we chose in place of the ID it assigns,
    /// so an allocation can be removed even if its response was lost.
    pub const fn resource_id_is_allocation_name(self) -> bool {
        matches!(self, Self::Docker)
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
    #[serde(flatten)]
    pub settings: PoolSettings,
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

/// Durable observations of the lifecycle, independent of daemon heartbeats.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MachineLifecycle {
    pub ready_at: Option<DateTime<Utc>>,
    pub reason: String,
    pub provision_attempts: u32,
    pub delete_attempts: u32,
    pub delete_failed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Machine {
    pub id: PublicId,
    pub org_id: PublicId,
    pub name: String,
    pub kind: MachineKind,
    #[serde(flatten)]
    pub defaults: MachineDefaults,
    #[serde(default)]
    pub lifecycle: MachineLifecycle,
    /// The exact quota reservation, retained until provider-confirmed removal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allocation: Option<Allocation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_observed_at: Option<DateTime<Utc>>,
    /// Pool allocations are private to the agent that requested them.
    /// BYO and legacy records do not carry an owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_agent_id: Option<PublicId>,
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

impl Machine {
    /// Cleanup knows only the name we asked for, because no provider response
    /// confirmed the allocation. The provider can still be creating it.
    pub fn allocation_unconfirmed(&self) -> bool {
        self.kind == MachineKind::Pool
            && self.lifecycle.ready_at.is_none()
            && self.provider_resource_id.as_ref() == Some(&self.name)
    }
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

impl ProcessState {
    pub const fn is_live(self) -> bool {
        matches!(self, Self::Queued | Self::Starting | Self::Running)
    }

    /// A disconnected session leaves an unknown outcome. Neither a late
    /// acceptance nor an output frame may reopen a finished/lost process.
    pub const fn admits(self, next: Self) -> bool {
        match self {
            Self::Queued => true,
            Self::Starting => !matches!(next, Self::Queued),
            Self::Running => !matches!(next, Self::Queued | Self::Starting),
            Self::Exited | Self::Failed | Self::Killed | Self::Unknown => false,
        }
    }
}

/// Typed process controls. The canonical spelling is also understood by
/// older daemons. Accept previous controller and daemon aliases on input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessAction {
    WriteStdin(String),
    Terminate,
    Interrupt,
}

impl ProcessAction {
    pub fn from_wire(kind: &str, payload: &serde_json::Value) -> Result<Self, String> {
        match kind {
            "write_stdin" | "stdin" | "write" => {
                let data = payload
                    .get("data")
                    .or_else(|| payload.get("input"))
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| "stdin action requires string data".to_owned())?;
                Ok(Self::WriteStdin(data.to_owned()))
            }
            "stop" | "kill" | "terminate" | "signal" => Ok(Self::Terminate),
            "interrupt" => Ok(Self::Interrupt),
            other => Err(format!("unsupported action_kind '{other}'")),
        }
    }

    pub fn offer(
        self,
        process_id: PublicId,
        process_action_id: PublicId,
        seq: i64,
    ) -> DaemonWsMessage {
        let (kind, payload) = match self {
            Self::WriteStdin(data) => ("write_stdin", serde_json::json!({"data": data})),
            Self::Terminate => ("terminate", serde_json::json!({})),
            Self::Interrupt => ("interrupt", serde_json::json!({})),
        };
        DaemonWsMessage::ActionOffer {
            process_id,
            process_action_id,
            action_kind: kind.to_owned(),
            seq,
            payload,
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::public_id::IdKind;
    use serde_json::json;

    #[test]
    fn process_actions_roundtrip_wire_aliases_and_reject_bad_payloads() {
        let pid = PublicId::new(IdKind::Process);
        let aid = PublicId::new(IdKind::ProcessAction);
        for action in [
            ProcessAction::WriteStdin("é\n".into()),
            ProcessAction::Terminate,
            ProcessAction::Interrupt,
        ] {
            let DaemonWsMessage::ActionOffer {
                process_id,
                process_action_id,
                seq,
                action_kind,
                payload,
            } = action.clone().offer(pid, aid, 7)
            else {
                panic!("missing action offer")
            };
            assert_eq!((process_id, process_action_id, seq), (pid, aid, 7));
            assert_eq!(ProcessAction::from_wire(&action_kind, &payload), Ok(action));
        }
        for kind in ["stdin", "write_stdin", "write"] {
            assert_eq!(
                ProcessAction::from_wire(kind, &json!({"input":"é"})),
                Ok(ProcessAction::WriteStdin("é".into()))
            );
            for invalid in [json!(null), json!({}), json!({"data":37})] {
                assert!(ProcessAction::from_wire(kind, &invalid).is_err());
            }
        }
        assert!(ProcessAction::from_wire("unknown", &json!({})).is_err());
    }

    #[test]
    fn process_state_graph_cannot_reopen_or_regress() {
        use ProcessState::*;
        let stages = [Queued, Starting, Running, Exited, Failed, Killed, Unknown];
        for (i, current) in stages.iter().enumerate() {
            assert_eq!(current.is_live(), i < 3);
            for (j, &next) in stages.iter().enumerate() {
                assert_eq!(current.admits(next), i < 3 && j >= i);
            }
        }
    }
}
