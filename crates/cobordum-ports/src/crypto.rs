use cobordum_domain::error::DomainResult;
use cobordum_domain::secret::{EncryptedSecretEnvelope, SecretEnvelopeAad};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Hybrid classical + NIST FIPS 204 (ML-DSA-65) post-quantum digital signature port.
pub trait PqcSignerPort: Send + Sync {
    fn key_id(&self) -> &str;
    fn algorithm_name(&self) -> &'static str;
    fn public_key_bundle_b64(&self) -> String;
    fn sign_hybrid(&self, message: &[u8]) -> DomainResult<String>;
    fn verify_hybrid(&self, message: &[u8], signature_b64: &str) -> DomainResult<()>;
}

/// Hybrid classical + NIST FIPS 203 (ML-KEM-768) post-quantum key encapsulation port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridKemEncapsulation {
    pub algorithm: String,
    pub x25519_ephemeral_pk_b64: String,
    pub ml_kem_ciphertext_b64: String,
    pub wrapped_payload_b64: String,
    pub nonce_b64: String,
}

pub trait PqcKemPort: Send + Sync {
    fn algorithm_name(&self) -> &'static str;
    fn public_encapsulation_key_b64(&self) -> String;
    fn seal_for_peer(
        &self,
        peer_pk_b64: &str,
        plaintext: &[u8],
    ) -> DomainResult<HybridKemEncapsulation>;
    fn open_sealed(&self, encap: &HybridKemEncapsulation) -> DomainResult<Vec<u8>>;
}

/// Quantum-resistant AES-256-GCM + HKDF-SHA3-256 versioned secret envelope & stateless token sealing port.
pub trait SecretEnvelopePort: Send + Sync {
    fn active_key_id(&self) -> &str;
    fn encrypt_payload(
        &self,
        aad: &SecretEnvelopeAad,
        payload: &BTreeMap<String, String>,
    ) -> DomainResult<EncryptedSecretEnvelope>;
    fn decrypt_payload(
        &self,
        aad: &SecretEnvelopeAad,
        envelope: &EncryptedSecretEnvelope,
    ) -> DomainResult<BTreeMap<String, String>>;
    fn rewrap_envelope(
        &self,
        aad: &SecretEnvelopeAad,
        envelope: &EncryptedSecretEnvelope,
    ) -> DomainResult<EncryptedSecretEnvelope>;
    fn seal_stateless_token(&self, purpose: &str, plaintext: &[u8]) -> DomainResult<String>;
    fn unseal_stateless_token(&self, purpose: &str, token: &str) -> DomainResult<Vec<u8>>;
}

/// Memory-hard Argon2id password hashing port.
pub trait PasswordHasherPort: Send + Sync {
    fn hash_password(&self, password: &str) -> DomainResult<String>;
    fn verify_password(&self, password: &str, encoded_hash: &str) -> DomainResult<bool>;
}
