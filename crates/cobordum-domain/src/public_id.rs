use crate::error::DomainError;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use uuid::Uuid;

const BASE32_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// All canonical Cobordum public ID kinds and their exact wire prefixes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum IdKind {
    Organization,
    Installation,
    User,
    Actor,
    Project,
    Agent,
    AgentConfig,
    AgentProfile,
    CronTrigger,
    EventWebhook,
    Budget,
    OtelExporter,
    Integration,
    IntegrationProfileChoice,
    IntegrationSubscription,
    IntegrationTarget,
    PersonalAccessToken,
    AgentEvent,
    AgentInput,
    AgentMachineBinding,
    AgentTurn,
    AgentInteraction,
    ModelCallContext,
    ContextCheckpoint,
    ToolCall,
    MachinePool,
    Machine,
    MachineDaemonToken,
    DaemonRuntime,
    ProjectMachineGrant,
    ProjectMachinePoolGrant,
    Process,
    ProcessAction,
    Artifact,
    OrgInvitation,
    Secret,
    SecretGrant,
    ModelProviderConfig,
    ConfiguredModel,
    ConfiguredModelRevision,
    ProjectModelGrant,
    MemoryStore,
    Skill,
    SkillRevision,
    SkillGrant,
    OrgApiKey,
    McpOauthFlow,
    IntegrationOauthFlow,
    OpenFactoryRun,
}

impl IdKind {
    pub const ALL: [IdKind; 49] = [
        Self::Organization,
        Self::Installation,
        Self::User,
        Self::Actor,
        Self::Project,
        Self::Agent,
        Self::AgentConfig,
        Self::AgentProfile,
        Self::CronTrigger,
        Self::EventWebhook,
        Self::Budget,
        Self::OtelExporter,
        Self::Integration,
        Self::IntegrationProfileChoice,
        Self::IntegrationSubscription,
        Self::IntegrationTarget,
        Self::PersonalAccessToken,
        Self::AgentEvent,
        Self::AgentInput,
        Self::AgentMachineBinding,
        Self::AgentTurn,
        Self::AgentInteraction,
        Self::ModelCallContext,
        Self::ContextCheckpoint,
        Self::ToolCall,
        Self::MachinePool,
        Self::Machine,
        Self::MachineDaemonToken,
        Self::DaemonRuntime,
        Self::ProjectMachineGrant,
        Self::ProjectMachinePoolGrant,
        Self::Process,
        Self::ProcessAction,
        Self::Artifact,
        Self::OrgInvitation,
        Self::Secret,
        Self::SecretGrant,
        Self::ModelProviderConfig,
        Self::ConfiguredModel,
        Self::ConfiguredModelRevision,
        Self::ProjectModelGrant,
        Self::MemoryStore,
        Self::Skill,
        Self::SkillRevision,
        Self::SkillGrant,
        Self::OrgApiKey,
        Self::McpOauthFlow,
        Self::IntegrationOauthFlow,
        Self::OpenFactoryRun,
    ];

    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Organization => "org",
            Self::Installation => "inst",
            Self::User => "usr",
            Self::Actor => "actr",
            Self::Project => "proj",
            Self::Agent => "agt",
            Self::AgentConfig => "acfg",
            Self::AgentProfile => "aprf",
            Self::CronTrigger => "cron",
            Self::EventWebhook => "whk",
            Self::Budget => "bdg",
            Self::OtelExporter => "otx",
            Self::Integration => "itg",
            Self::IntegrationProfileChoice => "ipc",
            Self::IntegrationSubscription => "isub",
            Self::IntegrationTarget => "itgt",
            Self::PersonalAccessToken => "pat",
            Self::AgentEvent => "evt",
            Self::AgentInput => "ain",
            Self::AgentMachineBinding => "amb",
            Self::AgentTurn => "trn",
            Self::AgentInteraction => "int",
            Self::ModelCallContext => "mcc",
            Self::ContextCheckpoint => "ccp",
            Self::ToolCall => "tcl",
            Self::MachinePool => "mpo",
            Self::Machine => "mch",
            Self::MachineDaemonToken => "mdt",
            Self::DaemonRuntime => "drt",
            Self::ProjectMachineGrant => "pmg",
            Self::ProjectMachinePoolGrant => "pmpg",
            Self::Process => "prc",
            Self::ProcessAction => "pac",
            Self::Artifact => "art",
            Self::OrgInvitation => "oinv",
            Self::Secret => "sec",
            Self::SecretGrant => "sgr",
            Self::ModelProviderConfig => "mpc",
            Self::ConfiguredModel => "mdl",
            Self::ConfiguredModelRevision => "mrev",
            Self::ProjectModelGrant => "pmog",
            Self::MemoryStore => "mst",
            Self::Skill => "skl",
            Self::SkillRevision => "skr",
            Self::SkillGrant => "skg",
            Self::OrgApiKey => "oak",
            Self::McpOauthFlow => "moaf",
            Self::IntegrationOauthFlow => "ioaf",
            Self::OpenFactoryRun => "frun",
        }
    }

    pub fn from_prefix(prefix: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.prefix() == prefix)
    }
}

/// Canonical Cobordum public ID: `<prefix>_<26-char lowercase RFC 4648 base32 UUID>`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PublicId {
    kind: IdKind,
    uuid: Uuid,
}

impl PublicId {
    pub fn new(kind: IdKind) -> Self {
        Self {
            kind,
            uuid: Uuid::now_v7(),
        }
    }

    pub fn from_uuid(kind: IdKind, uuid: Uuid) -> Result<Self, DomainError> {
        if uuid.is_nil() {
            return Err(DomainError::validation("public ID UUID must not be nil"));
        }
        Ok(Self { kind, uuid })
    }

    pub fn kind(self) -> IdKind {
        self.kind
    }

    pub fn uuid(self) -> Uuid {
        self.uuid
    }

    pub fn parse(expected: IdKind, raw: &str) -> Result<Self, DomainError> {
        let Some((prefix, token)) = raw.split_once('_') else {
            return Err(DomainError::validation(format!(
                "invalid public ID '{raw}': missing prefix separator"
            )));
        };
        if prefix != expected.prefix() {
            return Err(DomainError::validation(format!(
                "wrong public ID prefix: expected '{}', got '{prefix}'",
                expected.prefix()
            )));
        }
        let uuid = decode_base32_uuid(token)?;
        Self::from_uuid(expected, uuid)
    }

    pub fn parse_any(raw: &str) -> Result<Self, DomainError> {
        let Some((prefix, token)) = raw.split_once('_') else {
            return Err(DomainError::validation(format!(
                "invalid public ID '{raw}': missing prefix separator"
            )));
        };
        let Some(kind) = IdKind::from_prefix(prefix) else {
            return Err(DomainError::validation(format!(
                "unknown public ID prefix '{prefix}'"
            )));
        };
        let uuid = decode_base32_uuid(token)?;
        Self::from_uuid(kind, uuid)
    }

    pub fn encode(self) -> String {
        format!("{}_{}", self.kind.prefix(), encode_base32_uuid(self.uuid))
    }
}

impl fmt::Display for PublicId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.encode())
    }
}

impl fmt::Debug for PublicId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicId({})", self.encode())
    }
}

impl Serialize for PublicId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.encode())
    }
}

impl<'de> Deserialize<'de> for PublicId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse_any(&s).map_err(serde::de::Error::custom)
    }
}

/// Encode 16 UUID bytes into 26-char lowercase RFC 4648 base32 (no padding).
pub fn encode_base32_uuid(uuid: Uuid) -> String {
    let bytes = uuid.as_bytes();
    let mut out = String::with_capacity(26);
    let mut buffer: u32 = 0;
    let mut bits_left: u32 = 0;
    for &b in bytes {
        buffer = (buffer << 8) | u32::from(b);
        bits_left += 8;
        while bits_left >= 5 {
            bits_left -= 5;
            let idx = ((buffer >> bits_left) & 0x1f) as usize;
            out.push(BASE32_ALPHABET[idx] as char);
        }
    }
    if bits_left > 0 {
        let idx = ((buffer << (5 - bits_left)) & 0x1f) as usize;
        out.push(BASE32_ALPHABET[idx] as char);
    }
    out
}

/// Decode 26-char lowercase RFC 4648 base32 into a non-nil UUID, enforcing canonical round-trip.
pub fn decode_base32_uuid(token: &str) -> Result<Uuid, DomainError> {
    if token.len() != 26 {
        return Err(DomainError::validation(format!(
            "invalid public ID token length: expected 26, got {}",
            token.len()
        )));
    }
    let mut bytes = [0u8; 16];
    let mut buffer: u32 = 0;
    let mut bits_left: u32 = 0;
    let mut out_idx = 0usize;

    for ch in token.bytes() {
        let val: u32 = match ch {
            b'a'..=b'z' => u32::from(ch - b'a'),
            b'2'..=b'7' => u32::from(ch - b'2' + 26),
            _ => {
                return Err(DomainError::validation(
                    "public ID token must be lowercase RFC 4648 base32",
                ));
            }
        };
        buffer = (buffer << 5) | val;
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            if out_idx < 16 {
                bytes[out_idx] = ((buffer >> bits_left) & 0xff) as u8;
                out_idx += 1;
            }
        }
    }
    // Trailing 2 padding bits must be zero (enforced via canonical round-trip check).
    let uuid = Uuid::from_bytes(bytes);
    if uuid.is_nil() {
        return Err(DomainError::validation(
            "public ID must not encode nil UUID",
        ));
    }
    if encode_base32_uuid(uuid) != token {
        return Err(DomainError::validation(
            "non-canonical public ID base32 encoding",
        ));
    }
    Ok(uuid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::collections::HashSet;

    #[test]
    fn all_prefixes_are_unique() {
        let prefixes: HashSet<&str> = IdKind::ALL.iter().map(|k| k.prefix()).collect();
        assert_eq!(prefixes.len(), IdKind::ALL.len());
    }

    #[test]
    fn rejects_nil_and_wrong_prefix_and_non_canonical() {
        assert!(PublicId::from_uuid(IdKind::Agent, Uuid::nil()).is_err());
        assert!(PublicId::parse(IdKind::Agent, "agt_aaaaaaaaaaaaaaaaaaaaaaaaaa").is_err());
        let id = PublicId::new(IdKind::Organization);
        let encoded = id.encode();
        assert!(PublicId::parse(IdKind::Project, &encoded).is_err());
        assert_eq!(PublicId::parse(IdKind::Organization, &encoded).unwrap(), id);
        // Uppercase rejected
        assert!(PublicId::parse(IdKind::Organization, &encoded.to_uppercase()).is_err());
    }

    proptest! {
        #[test]
        fn prop_roundtrip_all_kinds(bytes in any::<[u8; 16]>(), kind_idx in 0usize..IdKind::ALL.len()) {
            let uuid = Uuid::from_bytes(bytes);
            let kind = IdKind::ALL[kind_idx];
            if uuid.is_nil() {
                prop_assert!(PublicId::from_uuid(kind, uuid).is_err());
            } else {
                let id = PublicId::from_uuid(kind, uuid).unwrap();
                let encoded = id.encode();
                let decoded = PublicId::parse(kind, &encoded).unwrap();
                prop_assert_eq!(decoded, id);
                prop_assert_eq!(PublicId::parse_any(&encoded).unwrap(), id);
            }
        }
    }
}
