//! NIST Post-Quantum & Hybrid Classical Cryptography Adapters.
//!
//! - Hybrid Signatures: Ed25519 + NIST FIPS 204 ML-DSA-65
//! - Hybrid KEM: X25519 + NIST FIPS 203 ML-KEM-768 + HKDF-SHA3-256 + AES-256-GCM
//! - Secret Envelope Encryption: AES-256-GCM (256-bit keys = 128-bit PQ security) + HKDF-SHA3-256
//! - Password Hashing: Argon2id

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL};
use cobordum_domain::error::{DomainError, DomainResult};
use cobordum_domain::secret::{EncryptedSecretEnvelope, SECRET_ENVELOPE_SCHEME, SecretEnvelopeAad};
use cobordum_ports::crypto::{
    HybridKemEncapsulation, PasswordHasherPort, PqcKemPort, PqcSignerPort, SecretEnvelopePort,
};
use ed25519_dalek::{Signature as EdSignature, Signer as _, SigningKey, VerifyingKey};
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen as KemKeyGen, SerDes as KemSerDes};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen as DsaKeyGen, SerDes as DsaSerDes, Signer as _, Verifier as _};
use hkdf::SimpleHkdf as Hkdf;
use rand::TryRng as _;
use serde::{Deserialize, Serialize};
use sha3::Sha3_256;
use std::collections::{BTreeMap, HashMap};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

fn fill_os_random(buf: &mut [u8]) -> DomainResult<()> {
    rand::rngs::SysRng
        .try_fill_bytes(buf)
        .map_err(|e| DomainError::internal(format!("OS CSPRNG error: {e}")))
}

const HYBRID_SIG_CONTEXT: &[u8] = b"cobordum-hybrid-ed25519-mldsa65-v1";
const HYBRID_SIG_ALG: &str = "Ed25519+ML-DSA-65";

#[derive(Debug, Serialize, Deserialize)]
struct HybridPublicKeyBundle {
    alg: String,
    ed25519_pk_b64: String,
    ml_dsa_65_pk_b64: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct HybridSignatureBundle {
    alg: String,
    ed25519_sig_b64: String,
    ml_dsa_65_sig_b64: String,
}

/// Hybrid classical (Ed25519) + NIST FIPS 204 Post-Quantum (ML-DSA-65) signer.
pub struct HybridPqcSigner {
    key_id: String,
    ed_sk: SigningKey,
    ed_pk: VerifyingKey,
    pq_pk: ml_dsa_65::PublicKey,
    pq_sk: ml_dsa_65::PrivateKey,
}

impl std::fmt::Debug for HybridPqcSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HybridPqcSigner")
            .field("key_id", &self.key_id)
            .field("algorithm", &self.algorithm_name())
            .finish()
    }
}

impl HybridPqcSigner {
    pub fn generate(key_id: impl Into<String>) -> DomainResult<Self> {
        let mut seed = Zeroizing::new([0u8; 32]);
        fill_os_random(seed.as_mut())?;
        Self::from_seed(key_id, &seed)
    }

    /// A signer with a public seed, for development installations without their
    /// own. A random one would invalidate the checkpoints at every restart.
    pub fn dev_default(key_id: impl Into<String>) -> DomainResult<Self> {
        Self::from_seed(key_id, b"cobordum-insecure-dev-signer-v1!")
    }

    /// Deterministically derives both Ed25519 and NIST FIPS 204 ML-DSA-65 keypairs from a persistent 32-byte seed,
    /// enabling consistent PQC verification across pod restarts and multi-replica K8s deployments.
    pub fn from_seed(key_id: impl Into<String>, master_seed: &[u8; 32]) -> DomainResult<Self> {
        let hk = Hkdf::<Sha3_256>::new(Some(b"cobordum-pqc-signer-v1"), master_seed);
        let mut ed_seed = Zeroizing::new([0u8; 32]);
        let mut pq_seed = Zeroizing::new([0u8; 32]);
        hk.expand(b"ed25519", ed_seed.as_mut())
            .map_err(|_| DomainError::internal("HKDF ed25519 seed expand failed"))?;
        hk.expand(b"ml-dsa-65", pq_seed.as_mut())
            .map_err(|_| DomainError::internal("HKDF ml-dsa-65 seed expand failed"))?;
        let ed_sk = SigningKey::from_bytes(&ed_seed);
        let ed_pk = ed_sk.verifying_key();
        let (pq_pk, pq_sk) = ml_dsa_65::KG::keygen_from_seed(&pq_seed);
        Ok(Self {
            key_id: key_id.into(),
            ed_sk,
            ed_pk,
            pq_pk,
            pq_sk,
        })
    }

    /// Pure static verifier verifying BOTH classical Ed25519 (`verify_strict`) and NIST FIPS 204
    /// ML-DSA-65 signatures against raw base64-encoded public keys.
    pub fn verify_with_public_key(
        ed25519_pk_b64: &str,
        ml_dsa_65_pk_b64: &str,
        message: &[u8],
        signature_b64: &str,
    ) -> DomainResult<()> {
        let ed_pk_bytes: [u8; 32] = B64
            .decode(ed25519_pk_b64.trim())
            .map_err(|_| DomainError::contract_violation("invalid base64 Ed25519 public key"))?
            .try_into()
            .map_err(|_| DomainError::contract_violation("invalid Ed25519 public key length"))?;
        let ed_pk = VerifyingKey::from_bytes(&ed_pk_bytes)
            .map_err(|_| DomainError::contract_violation("malformed Ed25519 public key"))?;

        let pq_pk_bytes: [u8; ml_dsa_65::PK_LEN] = B64
            .decode(ml_dsa_65_pk_b64.trim())
            .map_err(|_| DomainError::contract_violation("invalid base64 ML-DSA-65 public key"))?
            .try_into()
            .map_err(|_| DomainError::contract_violation("invalid ML-DSA-65 public key length"))?;
        let pq_pk = ml_dsa_65::PublicKey::try_from_bytes(pq_pk_bytes)
            .map_err(|_| DomainError::contract_violation("malformed ML-DSA-65 public key"))?;

        Self::verify_with_parsed_keys(&ed_pk, &pq_pk, message, signature_b64)
    }

    /// Pure static verifier accepting a base64-encoded `HybridPublicKeyBundle`
    /// (the format returned by `GET /api/v1/pqc/public-keys`).
    pub fn verify_with_public_key_bundle_b64(
        public_key_bundle_b64: &str,
        message: &[u8],
        signature_b64: &str,
    ) -> DomainResult<()> {
        let raw = B64
            .decode(public_key_bundle_b64.trim())
            .map_err(|_| DomainError::contract_violation("invalid base64 PQC public key bundle"))?;
        let bundle: HybridPublicKeyBundle = serde_json::from_slice(&raw)
            .map_err(|_| DomainError::contract_violation("malformed PQC public key bundle"))?;
        if bundle.alg != HYBRID_SIG_ALG {
            return Err(DomainError::contract_violation(
                "PQC public key bundle algorithm mismatch",
            ));
        }
        Self::verify_with_public_key(
            &bundle.ed25519_pk_b64,
            &bundle.ml_dsa_65_pk_b64,
            message,
            signature_b64,
        )
    }

    fn verify_with_parsed_keys(
        ed_pk: &VerifyingKey,
        pq_pk: &ml_dsa_65::PublicKey,
        message: &[u8],
        signature_b64: &str,
    ) -> DomainResult<()> {
        let raw = B64
            .decode(signature_b64)
            .map_err(|_| DomainError::contract_violation("invalid base64 hybrid signature"))?;
        let bundle: HybridSignatureBundle = serde_json::from_slice(&raw)
            .map_err(|_| DomainError::contract_violation("malformed hybrid signature bundle"))?;
        if bundle.alg != HYBRID_SIG_ALG {
            return Err(DomainError::contract_violation(
                "hybrid signature algorithm mismatch",
            ));
        }

        // 1. Verify classical Ed25519 signature strictly
        let ed_bytes = B64
            .decode(&bundle.ed25519_sig_b64)
            .map_err(|_| DomainError::contract_violation("invalid Ed25519 signature encoding"))?;
        let ed_arr: [u8; 64] = ed_bytes
            .try_into()
            .map_err(|_| DomainError::contract_violation("invalid Ed25519 signature length"))?;
        let ed_sig = EdSignature::from_bytes(&ed_arr);
        ed_pk.verify_strict(message, &ed_sig).map_err(|_| {
            DomainError::contract_violation("Ed25519 signature verification failed")
        })?;

        // 2. Verify NIST FIPS 204 ML-DSA-65 post-quantum signature
        let pq_bytes = B64
            .decode(&bundle.ml_dsa_65_sig_b64)
            .map_err(|_| DomainError::contract_violation("invalid ML-DSA-65 signature encoding"))?;
        let pq_arr: [u8; ml_dsa_65::SIG_LEN] = pq_bytes
            .try_into()
            .map_err(|_| DomainError::contract_violation("invalid ML-DSA-65 signature length"))?;
        if !pq_pk.verify(message, &pq_arr, HYBRID_SIG_CONTEXT) {
            return Err(DomainError::contract_violation(
                "ML-DSA-65 post-quantum signature verification failed",
            ));
        }
        Ok(())
    }
}

impl PqcSignerPort for HybridPqcSigner {
    fn key_id(&self) -> &str {
        &self.key_id
    }

    fn algorithm_name(&self) -> &'static str {
        HYBRID_SIG_ALG
    }

    fn public_key_bundle_b64(&self) -> String {
        let bundle = HybridPublicKeyBundle {
            alg: self.algorithm_name().to_owned(),
            ed25519_pk_b64: B64.encode(self.ed_pk.as_bytes()),
            ml_dsa_65_pk_b64: B64.encode(self.pq_pk.clone().into_bytes()),
        };
        B64.encode(serde_json::to_vec(&bundle).unwrap_or_default())
    }

    fn sign_hybrid(&self, message: &[u8]) -> DomainResult<String> {
        let ed_sig = self.ed_sk.sign(message);
        let pq_sig = self
            .pq_sk
            .try_sign(message, HYBRID_SIG_CONTEXT)
            .map_err(|e| DomainError::internal(format!("ML-DSA-65 signing failed: {e}")))?;
        let bundle = HybridSignatureBundle {
            alg: self.algorithm_name().to_owned(),
            ed25519_sig_b64: B64.encode(ed_sig.to_bytes()),
            ml_dsa_65_sig_b64: B64.encode(pq_sig),
        };
        let encoded = serde_json::to_vec(&bundle)
            .map_err(|e| DomainError::internal(format!("signature serialize error: {e}")))?;
        Ok(B64.encode(encoded))
    }

    fn verify_hybrid(&self, message: &[u8], signature_b64: &str) -> DomainResult<()> {
        Self::verify_with_parsed_keys(&self.ed_pk, &self.pq_pk, message, signature_b64)
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct HybridKemPublicBundle {
    alg: String,
    x25519_pk_b64: String,
    ml_kem_768_ek_b64: String,
}

/// Hybrid classical (X25519) + NIST FIPS 203 Post-Quantum (ML-KEM-768) key encapsulation.
pub struct HybridPqcKem {
    x_sk: x25519_dalek::StaticSecret,
    x_pk: x25519_dalek::PublicKey,
    pq_ek: ml_kem_768::EncapsKey,
    pq_dk: ml_kem_768::DecapsKey,
}

impl std::fmt::Debug for HybridPqcKem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HybridPqcKem")
            .field("algorithm", &self.algorithm_name())
            .finish()
    }
}

impl HybridPqcKem {
    pub fn generate() -> DomainResult<Self> {
        let mut seed = Zeroizing::new([0u8; 32]);
        fill_os_random(seed.as_mut())?;
        Self::from_seed(&seed)
    }

    /// Deterministically derives both X25519 and NIST FIPS 203 ML-KEM-768 keypairs from a persistent
    /// 32-byte seed so multi-replica deployments share consistent encapsulation keys.
    pub fn from_seed(seed: &[u8; 32]) -> DomainResult<Self> {
        let hk = Hkdf::<Sha3_256>::new(Some(b"cobordum-pqc-kem-v1"), seed);
        let mut x_seed = Zeroizing::new([0u8; 32]);
        let mut d_seed = Zeroizing::new([0u8; 32]);
        let mut z_seed = Zeroizing::new([0u8; 32]);
        hk.expand(b"x25519", x_seed.as_mut())
            .map_err(|_| DomainError::internal("HKDF x25519 seed expand failed"))?;
        hk.expand(b"ml-kem-768-d", d_seed.as_mut())
            .map_err(|_| DomainError::internal("HKDF ml-kem-768 d expand failed"))?;
        hk.expand(b"ml-kem-768-z", z_seed.as_mut())
            .map_err(|_| DomainError::internal("HKDF ml-kem-768 z expand failed"))?;
        let x_sk = x25519_dalek::StaticSecret::from(*x_seed);
        let x_pk = x25519_dalek::PublicKey::from(&x_sk);
        let (pq_ek, pq_dk) = ml_kem_768::KG::keygen_from_seed(*d_seed, *z_seed);
        Ok(Self {
            x_sk,
            x_pk,
            pq_ek,
            pq_dk,
        })
    }

    /// Derives the AES-256-GCM wrap key via HKDF-SHA3-256 binding both shared secrets AND
    /// transcript public context (`eph_pk || peer_x_pk || pq_ct`) per NIST SP 800-227 / X-Wing style combiners.
    fn derive_wrap_key(
        x_shared: &[u8],
        pq_shared: &[u8],
        eph_pk: &[u8; 32],
        peer_x_pk: &[u8; 32],
        pq_ct: &[u8],
    ) -> DomainResult<Zeroizing<[u8; 32]>> {
        let mut ikm = Zeroizing::new(Vec::with_capacity(x_shared.len() + pq_shared.len()));
        ikm.extend_from_slice(x_shared);
        ikm.extend_from_slice(pq_shared);
        let hk = Hkdf::<Sha3_256>::new(Some(b"cobordum-hybrid-kem-v1"), &ikm);
        let mut okm = Zeroizing::new([0u8; 32]);
        hk.expand_multi_info(
            &[b"aes-256-gcm-wrap-key", eph_pk, peer_x_pk, pq_ct],
            okm.as_mut(),
        )
        .map_err(|_| DomainError::internal("HKDF-SHA3-256 expand failed"))?;
        Ok(okm)
    }
}

impl PqcKemPort for HybridPqcKem {
    fn algorithm_name(&self) -> &'static str {
        "X25519+ML-KEM-768"
    }

    fn public_encapsulation_key_b64(&self) -> String {
        let bundle = HybridKemPublicBundle {
            alg: self.algorithm_name().to_owned(),
            x25519_pk_b64: B64.encode(self.x_pk.as_bytes()),
            ml_kem_768_ek_b64: B64.encode(self.pq_ek.clone().into_bytes()),
        };
        B64.encode(serde_json::to_vec(&bundle).unwrap_or_default())
    }

    fn seal_for_peer(
        &self,
        peer_pk_b64: &str,
        plaintext: &[u8],
    ) -> DomainResult<HybridKemEncapsulation> {
        let raw = B64
            .decode(peer_pk_b64)
            .map_err(|_| DomainError::validation("invalid peer hybrid KEM public key"))?;
        let peer: HybridKemPublicBundle = serde_json::from_slice(&raw)
            .map_err(|_| DomainError::validation("malformed peer hybrid KEM bundle"))?;
        if peer.alg != self.algorithm_name() {
            return Err(DomainError::validation(
                "peer hybrid KEM algorithm mismatch",
            ));
        }
        let x_bytes: [u8; 32] = B64
            .decode(&peer.x25519_pk_b64)
            .map_err(|_| DomainError::validation("invalid peer X25519 key"))?
            .try_into()
            .map_err(|_| DomainError::validation("invalid peer X25519 key length"))?;
        let peer_x_pk = x25519_dalek::PublicKey::from(x_bytes);

        let ek_bytes: [u8; ml_kem_768::EK_LEN] = B64
            .decode(&peer.ml_kem_768_ek_b64)
            .map_err(|_| DomainError::validation("invalid peer ML-KEM-768 key"))?
            .try_into()
            .map_err(|_| DomainError::validation("invalid peer ML-KEM-768 key length"))?;
        let peer_pq_ek = ml_kem_768::EncapsKey::try_from_bytes(ek_bytes)
            .map_err(|e| DomainError::validation(format!("invalid ML-KEM-768 ek: {e}")))?;

        let mut eph_seed = [0u8; 32];
        fill_os_random(&mut eph_seed)?;
        let eph_sk = x25519_dalek::StaticSecret::from(eph_seed);
        let eph_pk = x25519_dalek::PublicKey::from(&eph_sk);
        let x_shared = eph_sk.diffie_hellman(&peer_x_pk);
        if !x_shared.was_contributory() {
            return Err(DomainError::validation(
                "non-contributory peer X25519 public key",
            ));
        }

        let (pq_shared, pq_ct) = peer_pq_ek
            .try_encaps()
            .map_err(|e| DomainError::internal(format!("ML-KEM-768 encaps failed: {e}")))?;
        let pq_ct_bytes = pq_ct.into_bytes();

        let wrap_key = Self::derive_wrap_key(
            x_shared.as_bytes(),
            &pq_shared.into_bytes(),
            eph_pk.as_bytes(),
            peer_x_pk.as_bytes(),
            &pq_ct_bytes,
        )?;
        let cipher = Aes256Gcm::new_from_slice(wrap_key.as_ref())
            .map_err(|_| DomainError::internal("AES-256-GCM init failed"))?;
        let mut nonce_bytes = [0u8; 12];
        fill_os_random(&mut nonce_bytes)?;
        let ciphertext = cipher
            .encrypt(
                &Nonce::from(nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: b"cobordum-hybrid-kem-v1",
                },
            )
            .map_err(|_| DomainError::internal("hybrid KEM payload encryption failed"))?;

        Ok(HybridKemEncapsulation {
            algorithm: self.algorithm_name().to_owned(),
            x25519_ephemeral_pk_b64: B64.encode(eph_pk.as_bytes()),
            ml_kem_ciphertext_b64: B64.encode(pq_ct_bytes),
            wrapped_payload_b64: B64.encode(ciphertext),
            nonce_b64: B64.encode(nonce_bytes),
        })
    }

    fn open_sealed(&self, encap: &HybridKemEncapsulation) -> DomainResult<Vec<u8>> {
        if encap.algorithm != self.algorithm_name() {
            return Err(DomainError::validation("hybrid KEM algorithm mismatch"));
        }
        let eph_bytes: [u8; 32] = B64
            .decode(&encap.x25519_ephemeral_pk_b64)
            .map_err(|_| DomainError::validation("invalid ephemeral X25519 pk"))?
            .try_into()
            .map_err(|_| DomainError::validation("invalid ephemeral X25519 pk length"))?;
        let eph_pk = x25519_dalek::PublicKey::from(eph_bytes);
        let x_shared = self.x_sk.diffie_hellman(&eph_pk);
        if !x_shared.was_contributory() {
            return Err(DomainError::unauthorized(
                "non-contributory X25519 ephemeral key in hybrid KEM",
            ));
        }

        let ct_bytes: [u8; ml_kem_768::CT_LEN] = B64
            .decode(&encap.ml_kem_ciphertext_b64)
            .map_err(|_| DomainError::validation("invalid ML-KEM-768 ciphertext"))?
            .try_into()
            .map_err(|_| DomainError::validation("invalid ML-KEM-768 ciphertext length"))?;
        let pq_ct = ml_kem_768::CipherText::try_from_bytes(ct_bytes)
            .map_err(|e| DomainError::validation(format!("invalid ML-KEM-768 ct: {e}")))?;
        let pq_shared = self
            .pq_dk
            .try_decaps(&pq_ct)
            .map_err(|e| DomainError::internal(format!("ML-KEM-768 decaps failed: {e}")))?;

        let wrap_key = Self::derive_wrap_key(
            x_shared.as_bytes(),
            &pq_shared.into_bytes(),
            eph_pk.as_bytes(),
            self.x_pk.as_bytes(),
            &ct_bytes,
        )?;
        let cipher = Aes256Gcm::new_from_slice(wrap_key.as_ref())
            .map_err(|_| DomainError::internal("AES-256-GCM init failed"))?;
        let nonce_bytes: [u8; 12] = B64
            .decode(&encap.nonce_b64)
            .map_err(|_| DomainError::validation("invalid nonce"))?
            .try_into()
            .map_err(|_| DomainError::validation("invalid nonce length"))?;
        let ct = B64
            .decode(&encap.wrapped_payload_b64)
            .map_err(|_| DomainError::validation("invalid wrapped payload"))?;

        cipher
            .decrypt(
                &Nonce::from(nonce_bytes),
                Payload {
                    msg: &ct,
                    aad: b"cobordum-hybrid-kem-v1",
                },
            )
            .map_err(|_| DomainError::unauthorized("hybrid KEM decryption failed"))
    }
}

/// Versioned AES-256-GCM + HKDF-SHA3-256 Envelope Encryption with key rotation.
pub struct Aes256GcmEnvelopeCrypto {
    active_key_id: String,
    keys: HashMap<String, Zeroizing<[u8; 32]>>,
}

impl std::fmt::Debug for Aes256GcmEnvelopeCrypto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Aes256GcmEnvelopeCrypto")
            .field("active_key_id", &self.active_key_id)
            .field("key_count", &self.keys.len())
            .finish()
    }
}

impl Aes256GcmEnvelopeCrypto {
    pub fn new(active_key_id: String, raw_keys: HashMap<String, [u8; 32]>) -> DomainResult<Self> {
        if !raw_keys.contains_key(&active_key_id) {
            return Err(DomainError::validation(
                "active encryption key_id not found in key ring",
            ));
        }
        // Reject duplicate key material across distinct IDs (exact Cobordum invariant)
        let vals: Vec<(&String, &[u8; 32])> = raw_keys.iter().collect();
        for i in 0..vals.len() {
            for j in (i + 1)..vals.len() {
                if bool::from(vals[i].1.ct_eq(vals[j].1)) {
                    return Err(DomainError::validation(
                        "duplicate secret encryption key material across distinct key IDs",
                    ));
                }
            }
        }
        let keys = raw_keys
            .into_iter()
            .map(|(k, v)| (k, Zeroizing::new(v)))
            .collect();
        Ok(Self {
            active_key_id,
            keys,
        })
    }

    /// Loads versioned KEK ring from `COBORDUM_SECRET_ENCRYPTION_KEYS` JSON + `COBORDUM_SECRET_ENCRYPTION_ACTIVE_KEY_ID`.
    pub fn from_env_json(keys_json: &str, active_key_id: &str) -> DomainResult<Self> {
        let map: HashMap<String, String> = serde_json::from_str(keys_json).map_err(|e| {
            DomainError::validation(format!("invalid COBORDUM_SECRET_ENCRYPTION_KEYS JSON: {e}"))
        })?;
        let mut raw_keys = HashMap::with_capacity(map.len());
        for (kid, b64) in map {
            if kid.trim().is_empty() {
                return Err(DomainError::validation("encryption key_id cannot be empty"));
            }
            let decoded = B64.decode(b64.trim()).map_err(|e| {
                DomainError::validation(format!("invalid base64 for encryption key '{kid}': {e}"))
            })?;
            let arr: [u8; 32] = decoded.try_into().map_err(|_| {
                DomainError::validation(format!(
                    "encryption key '{kid}' must decode to exactly 32 bytes"
                ))
            })?;
            raw_keys.insert(kid, arr);
        }
        Self::new(active_key_id.to_owned(), raw_keys)
    }

    pub fn dev_default() -> DomainResult<Self> {
        let mut keys = HashMap::new();
        let hk = Hkdf::<Sha3_256>::new(Some(b"cobordum-dev-salt"), b"cobordum-insecure-dev-kek-v1");
        let mut dev_key = [0u8; 32];
        hk.expand(b"dev-kek", &mut dev_key)
            .map_err(|_| DomainError::internal("dev KEK derivation failed"))?;
        keys.insert("dev-v1".to_owned(), dev_key);
        Self::new("dev-v1".to_owned(), keys)
    }

    fn derive_kek(&self, key_id: &str) -> DomainResult<Zeroizing<[u8; 32]>> {
        let raw = self.keys.get(key_id).ok_or_else(|| {
            DomainError::internal(format!("unknown encryption key_id '{key_id}'"))
        })?;
        let hk = Hkdf::<Sha3_256>::new(Some(b"cobordum-kek-v1"), raw.as_ref());
        let mut out = Zeroizing::new([0u8; 32]);
        hk.expand(key_id.as_bytes(), out.as_mut())
            .map_err(|_| DomainError::internal("KEK HKDF-SHA3-256 expand failed"))?;
        Ok(out)
    }

    fn wrap_dek(
        &self,
        key_id: &str,
        dek: &[u8; 32],
        aad: &[u8],
    ) -> DomainResult<(Vec<u8>, [u8; 12])> {
        let kek = self.derive_kek(key_id)?;
        let cipher = Aes256Gcm::new_from_slice(kek.as_ref())
            .map_err(|_| DomainError::internal("KEK cipher init failed"))?;
        let mut nonce = [0u8; 12];
        fill_os_random(&mut nonce)?;
        let wrapped = cipher
            .encrypt(&Nonce::from(nonce), Payload { msg: dek, aad })
            .map_err(|_| DomainError::internal("DEK wrap failed"))?;
        // Cobordum invariant: immediately verify unwrap & constant-time compare
        let unwrapped = self.unwrap_dek(key_id, &wrapped, &nonce, aad)?;
        if !bool::from(unwrapped.as_ref().ct_eq(dek)) {
            return Err(DomainError::internal("DEK wrap self-verification failed"));
        }
        Ok((wrapped, nonce))
    }

    fn unwrap_dek(
        &self,
        key_id: &str,
        wrapped: &[u8],
        nonce: &[u8; 12],
        aad: &[u8],
    ) -> DomainResult<Zeroizing<[u8; 32]>> {
        let kek = self.derive_kek(key_id)?;
        let cipher = Aes256Gcm::new_from_slice(kek.as_ref())
            .map_err(|_| DomainError::internal("KEK cipher init failed"))?;
        let plain = cipher
            .decrypt(&Nonce::from(*nonce), Payload { msg: wrapped, aad })
            .map_err(|_| DomainError::unauthorized("secret DEK unwrap failed"))?;
        let arr: [u8; 32] = plain
            .try_into()
            .map_err(|_| DomainError::internal("unwrapped DEK has invalid length"))?;
        Ok(Zeroizing::new(arr))
    }
}

impl SecretEnvelopePort for Aes256GcmEnvelopeCrypto {
    fn active_key_id(&self) -> &str {
        &self.active_key_id
    }

    fn encrypt_payload(
        &self,
        aad: &SecretEnvelopeAad,
        payload: &BTreeMap<String, String>,
    ) -> DomainResult<EncryptedSecretEnvelope> {
        let aad_bytes = aad.canonical_bytes();
        let mut dek = Zeroizing::new([0u8; 32]);
        fill_os_random(dek.as_mut())?;

        let (wrapped_dek, dek_nonce) = self.wrap_dek(&self.active_key_id, &dek, &aad_bytes)?;
        let payload_json = Zeroizing::new(
            serde_json::to_vec(payload)
                .map_err(|e| DomainError::internal(format!("secret serialize failed: {e}")))?,
        );

        let cipher = Aes256Gcm::new_from_slice(dek.as_ref())
            .map_err(|_| DomainError::internal("DEK cipher init failed"))?;
        let mut payload_nonce = [0u8; 12];
        fill_os_random(&mut payload_nonce)?;
        let ct = cipher
            .encrypt(
                &Nonce::from(payload_nonce),
                Payload {
                    msg: payload_json.as_slice(),
                    aad: &aad_bytes,
                },
            )
            .map_err(|_| DomainError::internal("secret payload encryption failed"))?;

        Ok(EncryptedSecretEnvelope {
            scheme: SECRET_ENVELOPE_SCHEME.to_owned(),
            key_id: self.active_key_id.clone(),
            wrapped_by: "local".to_owned(),
            payload_keys: payload.keys().cloned().collect(),
            encrypted_dek_b64: B64.encode(wrapped_dek),
            dek_nonce_b64: B64.encode(dek_nonce),
            payload_nonce_b64: B64.encode(payload_nonce),
            ciphertext_b64: B64.encode(ct),
        })
    }

    fn decrypt_payload(
        &self,
        aad: &SecretEnvelopeAad,
        envelope: &EncryptedSecretEnvelope,
    ) -> DomainResult<BTreeMap<String, String>> {
        if envelope.scheme != SECRET_ENVELOPE_SCHEME {
            return Err(DomainError::validation(format!(
                "unsupported secret envelope scheme '{}'",
                envelope.scheme
            )));
        }
        let aad_bytes = aad.canonical_bytes();
        let wrapped_dek = B64
            .decode(&envelope.encrypted_dek_b64)
            .map_err(|_| DomainError::internal("invalid encrypted DEK"))?;
        let dek_nonce: [u8; 12] = B64
            .decode(&envelope.dek_nonce_b64)
            .map_err(|_| DomainError::internal("invalid DEK nonce"))?
            .try_into()
            .map_err(|_| DomainError::internal("invalid DEK nonce length"))?;
        let dek = self.unwrap_dek(&envelope.key_id, &wrapped_dek, &dek_nonce, &aad_bytes)?;

        let payload_nonce: [u8; 12] = B64
            .decode(&envelope.payload_nonce_b64)
            .map_err(|_| DomainError::internal("invalid payload nonce"))?
            .try_into()
            .map_err(|_| DomainError::internal("invalid payload nonce length"))?;
        let ct = B64
            .decode(&envelope.ciphertext_b64)
            .map_err(|_| DomainError::internal("invalid payload ciphertext"))?;

        let cipher = Aes256Gcm::new_from_slice(dek.as_ref())
            .map_err(|_| DomainError::internal("DEK cipher init failed"))?;
        let plain = Zeroizing::new(
            cipher
                .decrypt(
                    &Nonce::from(payload_nonce),
                    Payload {
                        msg: &ct,
                        aad: &aad_bytes,
                    },
                )
                .map_err(|_| DomainError::unauthorized("secret payload decryption failed"))?,
        );

        let map: BTreeMap<String, String> = serde_json::from_slice(plain.as_slice())
            .map_err(|e| DomainError::internal(format!("secret deserialize failed: {e}")))?;
        let actual_keys: Vec<String> = map.keys().cloned().collect();
        if actual_keys != envelope.payload_keys {
            return Err(DomainError::internal(
                "decrypted secret payload_keys mismatch",
            ));
        }
        Ok(map)
    }

    fn rewrap_envelope(
        &self,
        aad: &SecretEnvelopeAad,
        envelope: &EncryptedSecretEnvelope,
    ) -> DomainResult<EncryptedSecretEnvelope> {
        if envelope.scheme != SECRET_ENVELOPE_SCHEME {
            return Err(DomainError::validation(format!(
                "unsupported secret envelope scheme '{}'",
                envelope.scheme
            )));
        }
        let aad_bytes = aad.canonical_bytes();
        let wrapped_dek = B64
            .decode(&envelope.encrypted_dek_b64)
            .map_err(|_| DomainError::internal("invalid encrypted DEK"))?;
        let dek_nonce: [u8; 12] = B64
            .decode(&envelope.dek_nonce_b64)
            .map_err(|_| DomainError::internal("invalid DEK nonce"))?
            .try_into()
            .map_err(|_| DomainError::internal("invalid DEK nonce length"))?;
        let dek = self.unwrap_dek(&envelope.key_id, &wrapped_dek, &dek_nonce, &aad_bytes)?;
        let (new_wrapped, new_nonce) = self.wrap_dek(&self.active_key_id, &dek, &aad_bytes)?;

        let mut rotated = envelope.clone();
        rotated.key_id = self.active_key_id.clone();
        rotated.encrypted_dek_b64 = B64.encode(new_wrapped);
        rotated.dek_nonce_b64 = B64.encode(new_nonce);
        Ok(rotated)
    }

    fn seal_stateless_token(&self, purpose: &str, plaintext: &[u8]) -> DomainResult<String> {
        if plaintext.len() > 4096 {
            return Err(DomainError::validation(
                "sealed token plaintext exceeds 4096 bytes",
            ));
        }
        let aad = format!("cobordum-sealed-token/v1/{purpose}");
        let mut dek = Zeroizing::new([0u8; 32]);
        fill_os_random(dek.as_mut())?;
        let (wrapped_dek, dek_nonce) = self.wrap_dek(&self.active_key_id, &dek, aad.as_bytes())?;
        let cipher = Aes256Gcm::new_from_slice(dek.as_ref())
            .map_err(|_| DomainError::internal("sealed token cipher init failed"))?;
        let mut nonce = [0u8; 12];
        fill_os_random(&mut nonce)?;
        let ct = cipher
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| DomainError::internal("sealed token encryption failed"))?;

        #[derive(Serialize)]
        struct Sealed<'a> {
            v: u8,
            k: &'a str,
            wd: String,
            dn: String,
            n: String,
            c: String,
        }
        let blob = serde_json::to_vec(&Sealed {
            v: 1,
            k: &self.active_key_id,
            wd: B64URL.encode(wrapped_dek),
            dn: B64URL.encode(dek_nonce),
            n: B64URL.encode(nonce),
            c: B64URL.encode(ct),
        })
        .map_err(|e| DomainError::internal(e.to_string()))?;
        Ok(B64URL.encode(blob))
    }

    fn unseal_stateless_token(&self, purpose: &str, token: &str) -> DomainResult<Vec<u8>> {
        let aad = format!("cobordum-sealed-token/v1/{purpose}");
        let raw = B64URL
            .decode(token)
            .map_err(|_| DomainError::unauthorized("invalid sealed token encoding"))?;
        #[derive(Deserialize)]
        struct Sealed {
            v: u8,
            k: String,
            wd: String,
            dn: String,
            n: String,
            c: String,
        }
        let s: Sealed = serde_json::from_slice(&raw)
            .map_err(|_| DomainError::unauthorized("malformed sealed token"))?;
        if s.v != 1 {
            return Err(DomainError::unauthorized(
                "unsupported sealed token version",
            ));
        }
        let wrapped_dek = B64URL
            .decode(&s.wd)
            .map_err(|_| DomainError::unauthorized("invalid sealed token DEK"))?;
        let dek_nonce: [u8; 12] = B64URL
            .decode(&s.dn)
            .map_err(|_| DomainError::unauthorized("invalid sealed token DEK nonce"))?
            .try_into()
            .map_err(|_| DomainError::unauthorized("invalid sealed token DEK nonce len"))?;
        let dek = self.unwrap_dek(&s.k, &wrapped_dek, &dek_nonce, aad.as_bytes())?;
        let nonce: [u8; 12] = B64URL
            .decode(&s.n)
            .map_err(|_| DomainError::unauthorized("invalid sealed token nonce"))?
            .try_into()
            .map_err(|_| DomainError::unauthorized("invalid sealed token nonce len"))?;
        let ct = B64URL
            .decode(&s.c)
            .map_err(|_| DomainError::unauthorized("invalid sealed token ct"))?;
        let cipher = Aes256Gcm::new_from_slice(dek.as_ref())
            .map_err(|_| DomainError::internal("sealed token cipher init failed"))?;
        cipher
            .decrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: &ct,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| DomainError::unauthorized("sealed token verification failed"))
    }
}

/// Memory-hard Argon2id password hasher.
#[derive(Debug, Default, Clone, Copy)]
pub struct Argon2idPasswordHasher;

impl PasswordHasherPort for Argon2idPasswordHasher {
    fn hash_password(&self, password: &str) -> DomainResult<String> {
        let argon = Argon2::default();
        argon
            .hash_password(password.as_bytes())
            .map(|h| h.to_string())
            .map_err(|e| DomainError::internal(format!("argon2id hash failed: {e}")))
    }

    fn verify_password(&self, password: &str, encoded_hash: &str) -> DomainResult<bool> {
        let parsed = PasswordHash::new(encoded_hash)
            .map_err(|_| DomainError::unauthorized("invalid stored password hash"))?;
        Ok(Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use cobordum_domain::secret::SecretKind;

    #[test]
    fn hybrid_ed25519_ml_dsa_65_sign_verify_static_and_tamper_reject() {
        let signer = HybridPqcSigner::generate("pqc-sig-1").unwrap();
        let msg = b"cobordum dual-sandbox execution grant payload";
        let sig = signer.sign_hybrid(msg).unwrap();
        signer.verify_hybrid(msg, &sig).unwrap();
        assert!(signer.verify_hybrid(b"tampered message", &sig).is_err());

        // Pure static verification using public key bundle
        let bundle = signer.public_key_bundle_b64();
        HybridPqcSigner::verify_with_public_key_bundle_b64(&bundle, msg, &sig).unwrap();
        assert!(
            HybridPqcSigner::verify_with_public_key_bundle_b64(&bundle, b"tampered", &sig).is_err()
        );
        let other = HybridPqcSigner::generate("pqc-sig-2").unwrap();
        assert!(
            HybridPqcSigner::verify_with_public_key_bundle_b64(
                &other.public_key_bundle_b64(),
                msg,
                &sig,
            )
            .is_err()
        );
    }

    #[test]
    fn hybrid_x25519_ml_kem_768_from_seed_transcript_binding_and_checks() {
        let seed = [0x42u8; 32];
        let receiver1 = HybridPqcKem::from_seed(&seed).unwrap();
        let receiver2 = HybridPqcKem::from_seed(&seed).unwrap();
        assert_eq!(
            receiver1.public_encapsulation_key_b64(),
            receiver2.public_encapsulation_key_b64()
        );

        let sender = HybridPqcKem::generate().unwrap();
        let peer_pk = receiver1.public_encapsulation_key_b64();
        let mut encap = sender
            .seal_for_peer(&peer_pk, b"exec-only-secret-material")
            .unwrap();
        let opened = receiver2.open_sealed(&encap).unwrap();
        assert_eq!(opened, b"exec-only-secret-material");

        // Reject low-order all-zero X25519 ephemeral key (non-contributory)
        encap.x25519_ephemeral_pk_b64 = B64.encode([0u8; 32]);
        assert!(receiver2.open_sealed(&encap).is_err());

        // Reject peer bundle with mismatched algorithm
        let bad_bundle = B64.encode(
            serde_json::to_vec(&HybridKemPublicBundle {
                alg: "X25519-only".to_owned(),
                x25519_pk_b64: B64.encode([1u8; 32]),
                ml_kem_768_ek_b64: B64.encode([1u8; ml_kem_768::EK_LEN]),
            })
            .unwrap(),
        );
        assert!(sender.seal_for_peer(&bad_bundle, b"msg").is_err());
    }

    #[test]
    fn secret_envelope_encrypt_decrypt_scheme_check_and_key_rotation() {
        let mut ring = HashMap::new();
        ring.insert("k1".to_owned(), [1u8; 32]);
        ring.insert("k2".to_owned(), [2u8; 32]);
        let c1 = Aes256GcmEnvelopeCrypto::new("k1".to_owned(), ring.clone()).unwrap();
        let c2 = Aes256GcmEnvelopeCrypto::new("k2".to_owned(), ring).unwrap();

        let aad = SecretEnvelopeAad {
            schema_version: 1,
            org_id: "org_test".to_owned(),
            secret_id: "sec_test".to_owned(),
            version_id: "v1".to_owned(),
            version_number: 1,
            kind: SecretKind::Generic,
            payload_keys: vec!["value".to_owned()],
        };
        let mut payload = BTreeMap::new();
        payload.insert("value".to_owned(), "super-secret-value".to_owned());

        let env = c1.encrypt_payload(&aad, &payload).unwrap();
        assert_eq!(env.key_id, "k1");
        let rotated = c2.rewrap_envelope(&aad, &env).unwrap();
        assert_eq!(rotated.key_id, "k2");
        assert_eq!(c2.decrypt_payload(&aad, &rotated).unwrap(), payload);

        // Reject tampered scheme in decrypt_payload and rewrap_envelope
        let mut bad_scheme = rotated.clone();
        bad_scheme.scheme = "invalid-scheme-v0".to_owned();
        assert!(c2.decrypt_payload(&aad, &bad_scheme).is_err());
        assert!(c2.rewrap_envelope(&aad, &bad_scheme).is_err());

        let sealed = c2
            .seal_stateless_token("mcp-oauth-state", b"state-123")
            .unwrap();
        assert_eq!(
            c2.unseal_stateless_token("mcp-oauth-state", &sealed)
                .unwrap(),
            b"state-123"
        );
        assert!(c2.unseal_stateless_token("wrong-purpose", &sealed).is_err());
    }

    #[test]
    fn argon2id_password_verify() {
        let hasher = Argon2idPasswordHasher;
        let h = hasher.hash_password("Str0ng!Passw0rd#2026").unwrap();
        assert!(hasher.verify_password("Str0ng!Passw0rd#2026", &h).unwrap());
        assert!(!hasher.verify_password("Wrong!Passw0rd#2026", &h).unwrap());
    }
}
