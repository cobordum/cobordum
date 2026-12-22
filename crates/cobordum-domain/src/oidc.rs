//! OpenID Connect sign-in: which ID tokens and return addresses to accept.
use crate::error::{DomainError, DomainResult};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer};
use url::Url;

/// Tolerated difference between this clock and the provider's.
const CLOCK_SKEW_SECONDS: i64 = 60;

/// The verified contents of an ID token.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct IdTokenClaims {
    pub iss: String,
    pub sub: String,
    #[serde(deserialize_with = "one_or_many")]
    pub aud: Vec<String>,
    pub azp: Option<String>,
    pub exp: i64,
    pub iat: i64,
    pub nonce: Option<String>,
    pub email: Option<String>,
    #[serde(default, deserialize_with = "flag")]
    pub email_verified: bool,
    pub name: Option<String>,
}

fn one_or_many<'de, D: Deserializer<'de>>(source: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Audience {
        One(String),
        Many(Vec<String>),
    }
    Ok(match Audience::deserialize(source)? {
        Audience::One(one) => vec![one],
        Audience::Many(many) => many,
    })
}

/// Some providers send booleans as strings. Anything else is not a yes.
pub fn flag<'de, D: Deserializer<'de>>(source: D) -> Result<bool, D::Error> {
    let value = serde_json::Value::deserialize(source)?;
    Ok(value == true || value == "true")
}

/// Providers disagree with their own documents about a final slash.
pub fn same_issuer(a: &str, b: &str) -> bool {
    a.trim_end_matches('/') == b.trim_end_matches('/')
}

impl IdTokenClaims {
    /// Check that the token was issued by this provider, to this client, for
    /// this sign-in, and is current.
    pub fn validate(
        &self,
        issuer: &str,
        client_id: &str,
        nonce: &str,
        now: DateTime<Utc>,
    ) -> DomainResult<()> {
        let now = now.timestamp();
        let reason = if !same_issuer(&self.iss, issuer) {
            "issuer"
        } else if !self.aud.iter().any(|a| a == client_id)
            || self.azp.as_deref().is_some_and(|azp| azp != client_id)
            || (self.aud.len() > 1 && self.azp.is_none())
        {
            "audience"
        } else if self.nonce.as_deref() != Some(nonce) {
            "nonce"
        } else if self.exp.saturating_add(CLOCK_SKEW_SECONDS) <= now
            || self.iat > now.saturating_add(CLOCK_SKEW_SECONDS)
        {
            "validity period"
        } else if self.sub.is_empty() || self.sub.len() > 255 {
            "subject"
        } else {
            return Ok(());
        };
        Err(DomainError::unauthorized(format!(
            "the identity provider's token has an unexpected {reason}"
        )))
    }
}

/// Normalize a path of this origin to return to after sign-in. A browser
/// reads backslashes, control characters and `//` in ways that can leave the
/// origin, so decide on the parsed address.
pub fn return_path(raw: &str) -> DomainResult<String> {
    let invalid = || DomainError::validation("return_to must be a path on this server");
    if !raw.starts_with('/') || raw.len() > 1024 {
        return Err(invalid());
    }
    let base = Url::parse("http://origin.invalid/").map_err(|_| invalid())?;
    let url = base.join(raw).map_err(|_| invalid())?;
    let path = url.as_str().strip_prefix("http://origin.invalid");
    path.filter(|p| p.starts_with('/') && !p.starts_with("//"))
        .map(str::to_owned)
        .ok_or_else(invalid)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn check(changes: Value) -> DomainResult<()> {
        let now = Utc::now();
        let mut claims = json!({
            "iss": "https://id.example.com", "sub": "ada", "aud": "client",
            "exp": now.timestamp() + 300, "iat": now.timestamp(), "nonce": "n",
        });
        for (key, value) in changes.as_object().unwrap() {
            claims[key] = value.clone();
        }
        serde_json::from_value::<IdTokenClaims>(claims)
            .unwrap()
            .validate("https://id.example.com/", "client", "n", now)
    }

    #[test]
    fn a_token_must_be_for_this_client_and_sign_in() {
        let now = Utc::now().timestamp();
        for accepted in [
            json!({}),
            json!({"aud": ["client"]}),
            json!({"aud": ["client", "api"], "azp": "client"}),
            json!({"exp": now - 30}),
            json!({"iat": now + 30}),
        ] {
            assert!(check(accepted.clone()).is_ok(), "{accepted}");
        }
        for rejected in [
            json!({"iss": "https://id.example.com.evil.test"}),
            json!({"iss": "http://id.example.com"}),
            json!({"aud": "other"}),
            json!({"aud": []}),
            json!({"aud": ["client", "api"]}),
            json!({"azp": "other"}),
            json!({"nonce": "other"}),
            json!({"nonce": null}),
            json!({"exp": now - 90}),
            json!({"iat": now + 90}),
            json!({"sub": ""}),
        ] {
            assert!(check(rejected.clone()).is_err(), "{rejected}");
        }
    }

    #[test]
    fn only_an_explicit_yes_verifies_an_email() {
        for (value, expected) in [
            (json!(true), true),
            (json!("true"), true),
            (json!(false), false),
            (json!("false"), false),
            (json!(1), false),
            (Value::Null, false),
        ] {
            let claims: IdTokenClaims = serde_json::from_value(json!({
                "iss": "i", "sub": "s", "aud": "a", "exp": 1, "iat": 1, "email_verified": value,
            }))
            .unwrap();
            assert_eq!(claims.email_verified, expected, "{value}");
        }
    }

    #[test]
    fn return_addresses_stay_on_this_origin() {
        assert_eq!(
            return_path("/oauth/authorize?a=b c#d").unwrap(),
            "/oauth/authorize?a=b%20c#d"
        );
        for raw in [
            "",
            "home",
            "https://evil.test/",
            "//evil.test/",
            "/\\evil.test/",
            "/\t/evil.test/",
            "/.//evil.test/",
        ] {
            assert!(return_path(raw).is_err(), "{raw:?}");
        }
    }
}
