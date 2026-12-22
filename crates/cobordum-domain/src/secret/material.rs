//! Public write-only material is converted once into the existing map
//! consumed by encrypted versions. Debug output never includes field values.
use super::*;

type Payload = BTreeMap<String, String>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthRefresh {
    refresh_token: String,
    token_endpoint: String,
    client_id: String,
    client_secret: Option<String>,
    resource: String,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SecretMaterial {
    Generic {
        value: String,
    },
    GithubAppCredentials {
        app_id: String,
        private_key: String,
        webhook_secret: String,
    },
    AwsCredentials {
        access_key_id: String,
        secret_access_key: String,
        session_token: Option<String>,
        role_arn: Option<String>,
        external_id: Option<String>,
    },
    OauthTokenSet {
        access_token: String,
        access_token_expires_in_seconds: Option<i32>,
        refresh: Option<OAuthRefresh>,
        id_token: Option<String>,
        mcp_url: Option<String>,
        scopes: Option<String>,
        token_type: Option<String>,
    },
}

impl std::fmt::Debug for OAuthRefresh {
    fn fmt(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fmt.write_str("OAuthRefresh(<redacted>)")
    }
}

impl std::fmt::Debug for SecretMaterial {
    fn fmt(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fmt.write_str("SecretMaterial(<redacted>)")
    }
}

fn insert(payload: &mut Payload, key: &str, value: Option<String>) {
    if let Some(value) = value {
        payload.insert(key.to_owned(), value);
    }
}

impl SecretMaterial {
    pub fn into_payload(self, now: DateTime<Utc>) -> DomainResult<(SecretKind, Payload)> {
        let mut payload = Payload::new();
        let kind = match self {
            Self::Generic { value } => {
                payload.insert("value".into(), value);
                SecretKind::Generic
            }
            Self::GithubAppCredentials {
                app_id,
                private_key,
                webhook_secret,
            } => {
                if app_id.is_empty()
                    || app_id.starts_with('0')
                    || !app_id.bytes().all(|c| c.is_ascii_digit())
                {
                    return Err(DomainError::validation(
                        "app_id must be a positive decimal integer",
                    ));
                }
                payload.insert("app_id".into(), app_id);
                payload.insert("private_key".into(), private_key);
                payload.insert("webhook_secret".into(), webhook_secret);
                SecretKind::GithubAppCredentials
            }
            Self::AwsCredentials {
                access_key_id,
                secret_access_key,
                session_token,
                role_arn,
                external_id,
            } => {
                payload.insert("access_key_id".into(), access_key_id);
                payload.insert("secret_access_key".into(), secret_access_key);
                insert(&mut payload, "session_token", session_token);
                insert(&mut payload, "role_arn", role_arn);
                insert(&mut payload, "external_id", external_id);
                SecretKind::AwsCredentials
            }
            Self::OauthTokenSet {
                access_token,
                access_token_expires_in_seconds,
                refresh,
                id_token,
                mcp_url,
                scopes,
                token_type,
            } => {
                payload.insert("access_token".into(), access_token);
                if let Some(seconds) = access_token_expires_in_seconds {
                    set_access_token_expiry(&mut payload, now, seconds)?;
                }
                insert(&mut payload, "id_token", id_token);
                insert(&mut payload, "mcp_url", mcp_url);
                insert(&mut payload, "scopes", scopes);
                insert(&mut payload, "token_type", token_type);
                if let Some(refresh) = refresh {
                    payload.insert("refresh_token".into(), refresh.refresh_token);
                    payload.insert("token_endpoint".into(), refresh.token_endpoint);
                    payload.insert("client_id".into(), refresh.client_id);
                    payload.insert("resource".into(), refresh.resource);
                    insert(&mut payload, "client_secret", refresh.client_secret);
                }
                SecretKind::OauthTokenSet
            }
        };
        validate_secret_payload(kind, &payload)?;
        Ok((kind, payload))
    }
}

/// Persist the absolute deadline with the immutable encrypted version.
/// Neither a read, a metadata edit nor key rotation extends the lifetime.
pub fn set_access_token_expiry(
    payload: &mut Payload,
    now: DateTime<Utc>,
    seconds: i32,
) -> DomainResult<()> {
    let deadline = now
        .checked_add_signed(chrono::Duration::seconds(i64::from(seconds)))
        .filter(|_| seconds > 0)
        .ok_or_else(|| DomainError::validation("invalid access token lifetime"))?;
    payload.insert("access_token_expires_at".into(), deadline.to_rfc3339());
    Ok(())
}

pub fn check_access_token_expiry(payload: &Payload, now: DateTime<Utc>) -> DomainResult<()> {
    if let Some(raw) = payload.get("access_token_expires_at") {
        let end = DateTime::parse_from_rfc3339(raw)
            .map_err(|_| DomainError::validation("invalid access token expiration"))?;
        if end <= now {
            return Err(DomainError::forbidden("access token expired"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{from_value, json};

    #[test]
    fn expires_at_is_absolute_and_exclusive() {
        let now = DateTime::from_timestamp(1_750_000_000, 42).unwrap();
        for seconds in [1, 30, i32::MAX] {
            let material:SecretMaterial = from_value(json!({"kind":"oauth_token_set","access_token":"sample","access_token_expires_in_seconds":seconds})).unwrap();
            let (_, payload) = material.into_payload(now).unwrap();
            let deadline = now + chrono::Duration::seconds(i64::from(seconds));
            assert!(
                check_access_token_expiry(&payload, deadline - chrono::Duration::nanoseconds(1))
                    .is_ok()
            );
            assert!(check_access_token_expiry(&payload, deadline).is_err());
            assert!(
                check_access_token_expiry(&payload, deadline + chrono::Duration::seconds(1))
                    .is_err()
            );
        }
        let mut payload = BTreeMap::new();
        for n in [0, -1, i32::MIN] {
            assert!(set_access_token_expiry(&mut payload, now, n).is_err());
        }
        assert!(check_access_token_expiry(&payload, now).is_ok());
        payload.insert("access_token_expires_at".into(), "bad".into());
        assert!(check_access_token_expiry(&payload, now).is_err());
    }

    #[test]
    fn material_requires_an_unambiguous_complete_shape() {
        for value in [
            json!({"kind":"generic","value":"sample","access_token":"extra"}),
            json!({"kind":"oauth_token_set","access_token":"t","refresh":{"client_id":"c"}}),
            json!({"kind":"oauth_token_set","access_token":"t","access_token_expires_in_seconds":0}),
            json!({"kind":"github_app_credentials","app_id":"001","private_key":"p","webhook_secret":"w"}),
            json!({"kind":"aws_credentials","access_key_id":"id","secret_access_key":"s","external_id":"id"}),
        ] {
            assert!(
                from_value::<SecretMaterial>(value)
                    .ok()
                    .and_then(|v| v.into_payload(Utc::now()).ok())
                    .is_none()
            );
        }
    }
}
