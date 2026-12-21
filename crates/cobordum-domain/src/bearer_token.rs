use crate::error::DomainError;
use crc32fast::Hasher as Crc32Hasher;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const BASE62_ALPHABET: &[u8; 62] =
    b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
pub const SECRET_LEN: usize = 43;
pub const CHECKSUM_LEN: usize = 6;
pub const VERSION_TAG: &str = "v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BearerTokenKind {
    Pat,
    Org,
    Daemon,
    Oauth,
}

impl BearerTokenKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pat => "pat",
            Self::Org => "org",
            Self::Daemon => "daemon",
            Self::Oauth => "oauth",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "pat" => Some(Self::Pat),
            "org" => Some(Self::Org),
            "daemon" => Some(Self::Daemon),
            "oauth" => Some(Self::Oauth),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedBearerToken {
    pub kind: BearerTokenKind,
    pub raw: String,
    pub sha256_hash_hex: String,
}

/// Format: `cobordum_<kind>_v1_<43-char-base62>_<6-char-crc32-base62>`
pub fn format_bearer_token(kind: BearerTokenKind, secret: &str) -> Result<String, DomainError> {
    if secret.len() != SECRET_LEN || !secret.bytes().all(is_base62) {
        return Err(DomainError::validation(
            "bearer token secret must be 43 base62 characters",
        ));
    }
    let prefix = format!("cobordum_{}_{}_", kind.as_str(), VERSION_TAG);
    let checksum = compute_checksum(&prefix, secret);
    Ok(format!("{prefix}{secret}_{checksum}"))
}

/// Generate a base62 secret from uniform unbiased random bytes (rejects bytes >= 248).
pub fn encode_unbiased_secret_from_entropy(entropy: &[u8]) -> Result<String, DomainError> {
    let mut out = String::with_capacity(SECRET_LEN);
    for &b in entropy {
        if b < 248 {
            out.push(BASE62_ALPHABET[(b % 62) as usize] as char);
            if out.len() == SECRET_LEN {
                return Ok(out);
            }
        }
    }
    Err(DomainError::internal(
        "insufficient entropy to generate 43-char base62 secret",
    ))
}

/// Parse and verify CRC32 checksum of a Cobordum bearer token.
pub fn parse_bearer_token(raw: &str) -> Result<ParsedBearerToken, DomainError> {
    let parts: Vec<&str> = raw.split('_').collect();
    if parts.len() != 5 || parts[0] != "cobordum" || parts[2] != VERSION_TAG {
        return Err(DomainError::unauthorized("invalid bearer token format"));
    }
    let Some(kind) = BearerTokenKind::parse(parts[1]) else {
        return Err(DomainError::unauthorized("unknown bearer token kind"));
    };
    let secret = parts[3];
    let checksum = parts[4];
    if secret.len() != SECRET_LEN
        || !secret.bytes().all(is_base62)
        || checksum.len() != CHECKSUM_LEN
        || !checksum.bytes().all(is_base62)
    {
        return Err(DomainError::unauthorized("malformed bearer token payload"));
    }
    let prefix = format!("cobordum_{}_{}_", kind.as_str(), VERSION_TAG);
    let expected = compute_checksum(&prefix, secret);
    if !bool::from(subtle::ConstantTimeEq::ct_eq(
        checksum.as_bytes(),
        expected.as_bytes(),
    )) {
        return Err(DomainError::unauthorized("bearer token checksum mismatch"));
    }
    Ok(ParsedBearerToken {
        kind,
        raw: raw.to_owned(),
        sha256_hash_hex: hash_token_sha256(raw),
    })
}

pub fn hash_token_sha256(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hex::encode(hasher.finalize())
}

fn compute_checksum(prefix: &str, secret: &str) -> String {
    let mut crc = Crc32Hasher::new();
    crc.update(prefix.as_bytes());
    crc.update(secret.as_bytes());
    let mut val = crc.finalize();
    let mut buf = [b'0'; CHECKSUM_LEN];
    for i in (0..CHECKSUM_LEN).rev() {
        buf[i] = BASE62_ALPHABET[(val % 62) as usize];
        val /= 62;
    }
    String::from_utf8_lossy(&buf).into_owned()
}

fn is_base62(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn roundtrip_and_tamper_detection() {
        let secret = "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5zA7bC9d";
        assert_eq!(secret.len(), 43);
        let token = format_bearer_token(BearerTokenKind::Pat, secret).unwrap();
        let parsed = parse_bearer_token(&token).unwrap();
        assert_eq!(parsed.kind, BearerTokenKind::Pat);
        assert_eq!(parsed.sha256_hash_hex.len(), 64);

        // Tamper 1 char in secret
        let mut bytes = token.into_bytes();
        bytes[18] = if bytes[18] == b'a' { b'b' } else { b'a' };
        let tampered = String::from_utf8(bytes).unwrap();
        assert!(parse_bearer_token(&tampered).is_err());
    }

    proptest! {
        #[test]
        fn prop_all_kinds_roundtrip(
            entropy in prop::collection::vec(0u8..248u8, 64..128),
            kind_idx in 0usize..4
        ) {
            let kind = [
                BearerTokenKind::Pat,
                BearerTokenKind::Org,
                BearerTokenKind::Daemon,
                BearerTokenKind::Oauth,
            ][kind_idx];
            let secret = encode_unbiased_secret_from_entropy(&entropy).unwrap();
            let token = format_bearer_token(kind, &secret).unwrap();
            let parsed = parse_bearer_token(&token).unwrap();
            prop_assert_eq!(parsed.kind, kind);
        }
    }
}
