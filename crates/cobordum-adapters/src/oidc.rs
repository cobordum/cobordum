//! OpenID Connect provider client: discovery, code exchange and signatures.
use crate::ssrf_http::{build_ssrf_safe_client_for_url, read_bounded_response};
use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cobordum_domain::error::{DomainError, DomainResult, ErrorCode};
use cobordum_domain::oidc::{IdTokenClaims, flag, same_issuer};
use cobordum_domain::ssrf::SsrfPolicy;
use cobordum_ports::identity_provider::{AuthorizationRequest, IdentityProviderPort};
use reqwest::StatusCode;
use ring::signature;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant};
use url::Url;

const TIMEOUT: Duration = Duration::from_secs(10);
const METADATA_AGE: Duration = Duration::from_secs(3600);
const MAX_RESPONSE_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Deserialize)]
struct Metadata {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    userinfo_endpoint: Option<String>,
    token_endpoint_auth_methods_supported: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct TokenResponse {
    id_token: Option<String>,
    access_token: Option<String>,
}

#[derive(Deserialize)]
struct ErrorResponse {
    error: String,
}

#[derive(Deserialize)]
struct UserInfo {
    sub: String,
    email: Option<String>,
    #[serde(default, deserialize_with = "flag")]
    email_verified: bool,
    name: Option<String>,
}

#[derive(Deserialize)]
struct JwtHeader {
    alg: String,
    kid: Option<String>,
    crit: Option<serde_json::Value>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Jwk {
    kty: String,
    kid: Option<String>,
    alg: Option<String>,
    #[serde(rename = "use")]
    usage: Option<String>,
    crv: String,
    n: String,
    e: String,
    x: String,
    y: String,
}

#[derive(Deserialize)]
struct Jwks {
    keys: Vec<serde_json::Value>,
}

pub struct OidcIdentityProvider {
    policy: SsrfPolicy,
    issuer: String,
    client_id: String,
    client_secret: Option<String>,
    metadata: RwLock<Option<(Instant, Arc<Metadata>)>>,
}

impl std::fmt::Debug for OidcIdentityProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcIdentityProvider")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

fn unavailable(message: impl Into<String>) -> DomainError {
    DomainError::new(ErrorCode::UpstreamUnavailable, message)
}

fn rejected() -> DomainError {
    DomainError::unauthorized("the identity provider's token could not be verified")
}

impl OidcIdentityProvider {
    /// Without a secret this is a public client, protected by PKCE.
    pub fn new(
        policy: SsrfPolicy,
        issuer: &str,
        client_id: &str,
        client_secret: Option<String>,
    ) -> DomainResult<Self> {
        policy.validate_endpoint_url(issuer, "OIDC issuer")?;
        Ok(Self {
            policy,
            issuer: issuer.to_owned(),
            client_id: client_id.to_owned(),
            client_secret,
            metadata: RwLock::new(None),
        })
    }

    fn endpoint(&self, raw: &str, label: &str) -> DomainResult<(reqwest::Client, Url)> {
        let url = self
            .policy
            .validate_endpoint_url(raw, label)
            .map_err(|e| unavailable(e.message))?;
        let client = build_ssrf_safe_client_for_url(&self.policy, &url, TIMEOUT)?;
        Ok((client, url))
    }

    /// Never include a response body in an error: it can hold credentials.
    async fn send<T: DeserializeOwned>(
        request: reqwest::RequestBuilder,
        label: &str,
    ) -> DomainResult<T> {
        let response = request
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|e| unavailable(format!("{label} request failed: {}", e.without_url())))?;
        let status = response.status();
        let body = read_bounded_response(response, MAX_RESPONSE_BYTES).await?;
        if !status.is_success() {
            let reason = serde_json::from_slice::<ErrorResponse>(&body).map(|r| r.error);
            tracing::warn!(%status, reason = reason.unwrap_or_default(), "{label} failed");
            // RFC 6749, section 5.2: the code is invalid, expired or used.
            return Err(if status == StatusCode::BAD_REQUEST {
                DomainError::unauthorized("the identity provider did not accept the sign-in")
            } else {
                unavailable(format!("{label} answered with status {}", status.as_u16()))
            });
        }
        serde_json::from_slice(&body).map_err(|_| unavailable(format!("{label} answer is invalid")))
    }

    async fn metadata(&self) -> DomainResult<Arc<Metadata>> {
        let cached = self
            .metadata
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some((read_at, metadata)) = cached
            && read_at.elapsed() < METADATA_AGE
        {
            return Ok(metadata);
        }
        let raw = format!(
            "{}/.well-known/openid-configuration",
            self.issuer.trim_end_matches('/')
        );
        let (client, url) = self.endpoint(&raw, "OIDC discovery")?;
        let metadata: Metadata = Self::send(client.get(url), "OIDC discovery").await?;
        if !same_issuer(&metadata.issuer, &self.issuer) {
            return Err(unavailable("OIDC discovery describes another issuer"));
        }
        let metadata = Arc::new(metadata);
        *self
            .metadata
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some((Instant::now(), metadata.clone()));
        Ok(metadata)
    }

    fn authenticate(
        &self,
        request: reqwest::RequestBuilder,
        form: &mut Vec<(&str, String)>,
        methods: Option<&[String]>,
    ) -> DomainResult<reqwest::RequestBuilder> {
        let supports = |name: &str| methods.is_none_or(|m| m.iter().any(|m| m == name));
        let Some(secret) = &self.client_secret else {
            form.push(("client_id", self.client_id.clone()));
            return Ok(request);
        };
        if supports("client_secret_basic") {
            let encode = |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect();
            let (id, secret): (String, String) = (encode(&self.client_id), encode(secret));
            return Ok(request.basic_auth(id, Some(secret)));
        }
        if supports("client_secret_post") {
            form.push(("client_id", self.client_id.clone()));
            form.push(("client_secret", secret.clone()));
            return Ok(request);
        }
        Err(unavailable(
            "the identity provider supports neither client_secret_basic nor client_secret_post",
        ))
    }
}

fn decode<T: DeserializeOwned>(part: &str) -> DomainResult<T> {
    let bytes = URL_SAFE_NO_PAD.decode(part).map_err(|_| rejected())?;
    serde_json::from_slice(&bytes).map_err(|_| rejected())
}

/// Return the claims if one of the provider's keys signed the token. The key
/// decides the kind of signature, so a token cannot choose a weaker one.
fn verified_claims<T: DeserializeOwned>(token: &str, keys: &[Jwk]) -> DomainResult<T> {
    let (signed, signature) = token.rsplit_once('.').ok_or_else(rejected)?;
    let (header, claims) = signed.split_once('.').ok_or_else(rejected)?;
    let header: JwtHeader = decode(header)?;
    let signature = URL_SAFE_NO_PAD.decode(signature).map_err(|_| rejected())?;
    if header.crit.is_some() {
        return Err(rejected());
    }
    let trusted = keys
        .iter()
        .filter(|k| header.kid.is_none() || k.kid == header.kid)
        .filter(|k| k.alg.as_ref().is_none_or(|alg| *alg == header.alg))
        .filter(|k| k.usage.as_ref().is_none_or(|usage| usage == "sig"))
        .any(|k| signed_by(k, &header.alg, signed.as_bytes(), &signature).is_some());
    if trusted {
        decode(claims)
    } else {
        Err(rejected())
    }
}

fn signed_by(key: &Jwk, alg: &str, message: &[u8], signature: &[u8]) -> Option<()> {
    let bytes = |part: &str| URL_SAFE_NO_PAD.decode(part).ok();
    match (alg, key.kty.as_str(), key.crv.as_str()) {
        ("RS256", "RSA", _) => signature::RsaPublicKeyComponents {
            n: bytes(&key.n)?,
            e: bytes(&key.e)?,
        }
        .verify(&signature::RSA_PKCS1_2048_8192_SHA256, message, signature)
        .ok(),
        ("ES256", "EC", "P-256") => {
            let point = [vec![4], bytes(&key.x)?, bytes(&key.y)?].concat();
            signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, point)
                .verify(message, signature)
                .ok()
        }
        ("EdDSA", "OKP", "Ed25519") => {
            signature::UnparsedPublicKey::new(&signature::ED25519, bytes(&key.x)?)
                .verify(message, signature)
                .ok()
        }
        _ => None,
    }
}

#[async_trait]
impl IdentityProviderPort for OidcIdentityProvider {
    async fn authorization_url(&self, request: AuthorizationRequest<'_>) -> DomainResult<String> {
        let metadata = self.metadata().await?;
        let mut url = self
            .policy
            .validate_endpoint_url(&metadata.authorization_endpoint, "OIDC authorization")
            .map_err(|e| unavailable(e.message))?;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.client_id)
            .append_pair("redirect_uri", request.redirect_uri)
            .append_pair("scope", "openid email profile")
            .append_pair("state", request.state)
            .append_pair("nonce", request.nonce)
            .append_pair("code_challenge", request.code_challenge)
            .append_pair("code_challenge_method", "S256");
        Ok(url.into())
    }

    async fn redeem_code(
        &self,
        code: &str,
        redirect_uri: &str,
        code_verifier: &str,
    ) -> DomainResult<IdTokenClaims> {
        let metadata = self.metadata().await?;
        let mut form = vec![
            ("grant_type", "authorization_code".to_owned()),
            ("code", code.to_owned()),
            ("redirect_uri", redirect_uri.to_owned()),
            ("code_verifier", code_verifier.to_owned()),
        ];
        let (client, url) = self.endpoint(&metadata.token_endpoint, "OIDC token")?;
        let methods = metadata.token_endpoint_auth_methods_supported.as_deref();
        let request = self.authenticate(client.post(url), &mut form, methods)?;
        let tokens: TokenResponse = Self::send(request.form(&form), "OIDC token").await?;
        let id_token = tokens
            .id_token
            .ok_or_else(|| unavailable("the identity provider returned no ID token"))?;

        // Only a redeemed code gets here, so read the current keys each time.
        // A cache would have to guess when the provider rotates them.
        let (client, url) = self.endpoint(&metadata.jwks_uri, "OIDC keys")?;
        let jwks: Jwks = Self::send(client.get(url), "OIDC keys").await?;
        let keys: Vec<Jwk> = jwks
            .keys
            .into_iter()
            .filter_map(|key| serde_json::from_value(key).ok())
            .collect();
        let mut claims: IdTokenClaims = verified_claims(&id_token, &keys)?;

        if claims.email.is_none()
            && let Some(endpoint) = &metadata.userinfo_endpoint
            && let Some(token) = &tokens.access_token
        {
            let (client, url) = self.endpoint(endpoint, "OIDC userinfo")?;
            let info: UserInfo =
                Self::send(client.get(url).bearer_auth(token), "OIDC userinfo").await?;
            if info.sub != claims.sub {
                return Err(rejected());
            }
            claims.email = info.email;
            claims.email_verified = info.email_verified;
            claims.name = claims.name.or(info.name);
        }
        Ok(claims)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, Ed25519KeyPair, KeyPair};
    use serde_json::{Value, json};

    fn token(header: Value, sign: impl Fn(&[u8]) -> Vec<u8>) -> String {
        let part = |v: Value| URL_SAFE_NO_PAD.encode(v.to_string());
        let signed = format!("{}.{}", part(header), part(json!({"sub": "ada"})));
        let signature = URL_SAFE_NO_PAD.encode(sign(signed.as_bytes()));
        format!("{signed}.{signature}")
    }

    fn verify(token: &str, keys: &[Value]) -> DomainResult<Value> {
        let keys: Vec<Jwk> = keys
            .iter()
            .map(|k| serde_json::from_value(k.clone()).unwrap())
            .collect();
        verified_claims(token, &keys)
    }

    fn ed25519() -> (Ed25519KeyPair, Value) {
        let document = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(document.as_ref()).unwrap();
        let x = URL_SAFE_NO_PAD.encode(pair.public_key());
        (
            pair,
            json!({"kty": "OKP", "crv": "Ed25519", "x": x, "kid": "a"}),
        )
    }

    /// RFC 7515, appendix A.2.
    #[test]
    fn rs256_matches_the_published_example() {
        let key = json!({"kty": "RSA", "e": "AQAB", "n": concat!(
            "ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddx",
            "HmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMs",
            "D1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSH",
            "SXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdV",
            "MTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8",
            "NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ",
        )});
        let header = "eyJhbGciOiJSUzI1NiJ9";
        let payload = concat!(
            "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFt",
            "cGxlLmNvbS9pc19yb290Ijp0cnVlfQ",
        );
        let signature = concat!(
            "cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7",
            "AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4",
            "BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K",
            "0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqv",
            "hJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrB",
            "p0igcN_IoypGlUPQGe77Rw",
        );
        let token = |payload: &str| format!("{header}.{payload}.{signature}");
        let claims = verify(&token(payload), std::slice::from_ref(&key)).unwrap();
        assert_eq!(claims["iss"], "joe");
        let changed = URL_SAFE_NO_PAD.encode(r#"{"iss":"eve"}"#);
        assert!(verify(&token(&changed), &[key]).is_err());
    }

    #[test]
    fn es256_and_eddsa_accept_only_the_key_that_signed() {
        let random = SystemRandom::new();
        let algorithm = &signature::ECDSA_P256_SHA256_FIXED_SIGNING;
        let document = EcdsaKeyPair::generate_pkcs8(algorithm, &random).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(algorithm, document.as_ref(), &random).unwrap();
        let point = pair.public_key().as_ref();
        let ec = json!({
            "kty": "EC", "crv": "P-256",
            "x": URL_SAFE_NO_PAD.encode(&point[1..33]), "y": URL_SAFE_NO_PAD.encode(&point[33..]),
        });
        let es256 = token(json!({"alg": "ES256"}), |m| {
            pair.sign(&random, m).unwrap().as_ref().to_vec()
        });
        let (ed, ed_key) = ed25519();
        let eddsa = token(json!({"alg": "EdDSA", "kid": "a"}), |m| {
            ed.sign(m).as_ref().to_vec()
        });
        let keys = [ed25519().1, ec.clone(), ed_key.clone()];
        for token in [&es256, &eddsa] {
            assert_eq!(verify(token, &keys).unwrap()["sub"], "ada");
        }
        assert!(verify(&es256, &[ed_key]).is_err());
        assert!(verify(&eddsa, &[ec, ed25519().1]).is_err());
    }

    #[test]
    fn a_token_cannot_choose_how_it_is_checked() {
        let (pair, key) = ed25519();
        let sign = |header| token(header, |m| pair.sign(m).as_ref().to_vec());
        let accepted = sign(json!({"alg": "EdDSA", "kid": "a"}));
        assert!(verify(&accepted, std::slice::from_ref(&key)).is_ok());
        for header in [
            json!({"alg": "none"}),
            json!({"alg": "HS256", "kid": "a"}),
            json!({"alg": "RS256", "kid": "a"}),
            json!({"alg": "EdDSA", "kid": "b"}),
            json!({"alg": "EdDSA", "kid": "a", "crit": ["exp"]}),
        ] {
            let token = sign(header.clone());
            assert!(
                verify(&token, std::slice::from_ref(&key)).is_err(),
                "{header}"
            );
        }
        for (field, value) in [("use", "enc"), ("alg", "ES256")] {
            let mut other = key.clone();
            other[field] = json!(value);
            assert!(verify(&accepted, &[other]).is_err(), "{field}");
        }
        let unsigned = accepted.rsplit_once('.').unwrap().0;
        for broken in [format!("{unsigned}."), unsigned.to_owned(), String::new()] {
            assert!(verify(&broken, std::slice::from_ref(&key)).is_err());
        }
    }
}
