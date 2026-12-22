//! Sign-in through an external OpenID Connect provider.
use super::*;
use crate::context::OidcSignIn;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cobordum_domain::oidc::{IdTokenClaims, return_path, same_issuer};
use cobordum_ports::identity_provider::{AuthorizationRequest, IdentityProviderPort};

const PURPOSE: &str = "oidc-sign-in-v1";
/// Time to finish signing in at the provider.
pub const OIDC_SIGN_IN_SECONDS: i64 = 600;
/// Shorter than a password session, so that a user who was disabled at the
/// provider loses access. Signing in again is only a redirect.
const SESSION: Duration = Duration::hours(24);

/// Kept by the browser between leaving for the provider and coming back, so
/// that anonymous callers cannot fill the database. It is sealed, because the
/// verifier and nonce must stay secret.
#[derive(Serialize, Deserialize)]
struct Pending {
    state: String,
    nonce: String,
    verifier: String,
    return_to: Option<String>,
    expires_at: i64,
}

/// Where to send the browser, and the cookie value that it must bring back.
pub struct OidcStart {
    pub url: String,
    pub pending: String,
}

impl std::fmt::Debug for OidcStart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcStart").finish_non_exhaustive()
    }
}

/// Unique for a user of a provider, whatever characters the subject has.
fn identity_name(claims: &IdTokenClaims) -> String {
    let issuer = claims.iss.trim_end_matches('/');
    hash_token_sha256(&format!("{}:{issuer}{}", issuer.len(), claims.sub))
}

/// An address counts only when the provider says that it checked it.
fn verified_email(claims: &IdTokenClaims, settings: &OidcSignIn) -> DomainResult<Option<String>> {
    let email = claims
        .email
        .as_deref()
        .filter(|_| claims.email_verified)
        .map(normalize_email)
        .transpose()?;
    let domain = email.as_deref().and_then(|e| e.rsplit_once('@'));
    if settings.allowed_domains.is_empty()
        || domain.is_some_and(|(_, domain)| settings.allowed_domains.iter().any(|d| d == domain))
    {
        Ok(email)
    } else {
        Err(DomainError::forbidden(
            "sign-in needs a verified email address in an allowed domain",
        ))
    }
}

impl AuthOrgService {
    fn oidc(&self) -> DomainResult<(&OidcSignIn, &str, &dyn IdentityProviderPort)> {
        let config = self.deps.config.oidc.as_ref();
        match (config, &self.deps.identity_provider) {
            (Some(config), Some(provider)) => config
                .sign_in
                .as_ref()
                .map(|sign_in| (sign_in, config.issuer.as_str(), provider.as_ref())),
            _ => None,
        }
        .ok_or_else(|| DomainError::not_found("sign-in through an identity provider is not set up"))
    }

    fn oidc_redirect_uri(&self) -> String {
        format!("{}/api/auth/oidc/callback", self.deps.config.public_url)
    }

    pub async fn start_oidc(&self, return_to: Option<&str>) -> DomainResult<OidcStart> {
        let (_, _, provider) = self.oidc()?;
        let random = || URL_SAFE_NO_PAD.encode(self.deps.ids.random_bytes(32));
        let pending = Pending {
            state: random(),
            nonce: random(),
            verifier: random(),
            return_to: return_to.map(return_path).transpose()?,
            expires_at: self.deps.clock.now().timestamp() + OIDC_SIGN_IN_SECONDS,
        };
        let url = provider
            .authorization_url(AuthorizationRequest {
                redirect_uri: &self.oidc_redirect_uri(),
                state: &pending.state,
                nonce: &pending.nonce,
                code_challenge: &URL_SAFE_NO_PAD.encode(Sha256::digest(&pending.verifier)),
            })
            .await?;
        let bytes =
            serde_json::to_vec(&pending).map_err(|e| DomainError::internal(e.to_string()))?;
        let pending = self
            .deps
            .secret_crypto
            .seal_stateless_token(PURPOSE, &bytes)?;
        Ok(OidcStart { url, pending })
    }

    /// Check that this browser started the sign-in. Do this before anything
    /// else in the provider's answer is believed or shown.
    fn pending_oidc(&self, pending: &str, state: &str) -> DomainResult<Pending> {
        self.deps
            .secret_crypto
            .unseal_stateless_token(PURPOSE, pending)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Pending>(&bytes).ok())
            .filter(|p| {
                p.expires_at > self.deps.clock.now().timestamp()
                    && bool::from(p.state.as_bytes().ct_eq(state.as_bytes()))
            })
            .ok_or_else(|| {
                DomainError::unauthorized("this sign-in has expired or belongs to another browser")
            })
    }

    /// `answer` is the code, or the error that the provider reported.
    /// Returns the session and the path to continue at.
    pub async fn finish_oidc(
        &self,
        pending: &str,
        state: &str,
        issuer: Option<&str>,
        answer: Result<&str, &str>,
    ) -> DomainResult<(AuthSessionTokens, Option<String>)> {
        let (settings, expected, provider) = self.oidc()?;
        let pending = self.pending_oidc(pending, state)?;
        if issuer.is_some_and(|issuer| !same_issuer(issuer, expected)) {
            return Err(DomainError::unauthorized(
                "the answer came from another identity provider",
            ));
        }
        let code = answer.map_err(|reason| {
            tracing::warn!(reason, "the identity provider refused a sign-in");
            DomainError::unauthorized("the identity provider did not complete the sign-in")
        })?;
        let claims = provider
            .redeem_code(code, &self.oidc_redirect_uri(), &pending.verifier)
            .await?;
        claims.validate(
            expected,
            &settings.client_id,
            &pending.nonce,
            self.deps.clock.now(),
        )?;
        let email = verified_email(&claims, settings)?;
        // Two first sign-ins can race to create the same account. The one
        // that loses finds it on the second try.
        let tokens = match self.oidc_session(&claims, email.as_deref(), settings).await {
            Err(e) if e.code == ErrorCode::Conflict => {
                self.oidc_session(&claims, email.as_deref(), settings)
                    .await?
            }
            result => result?,
        };
        Ok((tokens, pending.return_to))
    }

    async fn oidc_session(
        &self,
        claims: &IdTokenClaims,
        email: Option<&str>,
        settings: &OidcSignIn,
    ) -> DomainResult<AuthSessionTokens> {
        let store = &self.deps.resources;
        let name = identity_name(claims);
        let identity = store.find_by_name(KIND_IDENTITY, None, None, &name).await?;
        // Read before the transaction, which can hold the only connection. The
        // locks below then confirm what was read.
        let found = match (&identity, email) {
            (None, Some(email)) => store.find_by_name(KIND_USER, None, None, email).await?,
            _ => None,
        };
        let mut tx = store.begin_resource_write().await?;
        let mut entries = Vec::new();
        let entry = |user: PublicId, action, details| {
            let target = Some(user.encode());
            self.audit.succeeded(
                None,
                None,
                Some(user),
                AuditCategory::Auth,
                action,
                target,
                details,
            )
        };
        let user = if let Some(identity) = identity {
            let owner = identity.parent_id.as_deref().unwrap_or_default();
            let account = lock_user(&mut *tx, PublicId::parse(IdKind::User, owner)?).await?;
            // The account may have been deactivated in the meantime.
            if tx.lock(KIND_IDENTITY, &identity.id).await?.as_ref() != Some(&identity) {
                return Err(DomainError::conflict("the identity changed; sign in again"));
            }
            deserialize(&account)?
        } else {
            let email = email.ok_or_else(|| {
                DomainError::forbidden(
                    "the first sign-in needs an email address that the identity provider has verified",
                )
            })?;
            let user = match found {
                Some(found) => {
                    let id = PublicId::parse(IdKind::User, &found.id)?;
                    let account = lock_user(&mut *tx, id).await?;
                    if account.name.as_deref() != Some(email) {
                        return Err(DomainError::conflict("the account changed; sign in again"));
                    }
                    // A provider can give a former user's address to someone
                    // else, who must not get that user's account.
                    let filter = ResourceFilter {
                        parent_id: Some(&account.id),
                        ..Default::default()
                    };
                    let linked = tx.list(KIND_IDENTITY, filter).await?;
                    if linked.iter().any(|row| row.name.as_ref() == Some(&name)) {
                        return Err(DomainError::conflict("the identity was just linked"));
                    }
                    if !linked.is_empty() {
                        return Err(DomainError::forbidden(
                            "this email address belongs to an account with another identity",
                        ));
                    }
                    deserialize::<User>(&account)?
                }
                None if settings.signup_enabled => {
                    let user = new_user(email, claims.name.as_deref(), self.deps.clock.now());
                    self.insert_user(&mut *tx, &user, None).await?;
                    entries.push(entry(
                        user.id,
                        "auth.user_created",
                        serde_json::json!({"method": "oidc"}),
                    ));
                    user
                }
                None => {
                    return Err(DomainError::forbidden(
                        "there is no account for this email address",
                    ));
                }
            };
            let now = self.deps.clock.now();
            tx.insert_unique_name(&StoredResource {
                id: self.deps.ids.next_uuid().to_string(),
                org_id: None,
                project_id: None,
                parent_id: Some(user.id.encode()),
                kind: KIND_IDENTITY.to_owned(),
                name: Some(name),
                state: Some("active".to_owned()),
                payload: serde_json::json!({"issuer": claims.iss, "subject": claims.sub}),
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;
            let details = serde_json::json!({"issuer": claims.iss});
            entries.push(entry(user.id, "auth.identity_linked", details));
            user
        };
        let id = user.id;
        let tokens = self.issue_browser_session(&mut *tx, user, SESSION).await?;
        entries.push(entry(
            id,
            "auth.login",
            serde_json::json!({"method": "oidc"}),
        ));
        self.audit.commit_with_audit(tx, entries).await?;
        Ok(tokens)
    }
}

/// A provider's display name is a suggestion, so an unusable one is ignored.
fn new_user(email: &str, name: Option<&str>, now: chrono::DateTime<chrono::Utc>) -> User {
    User {
        id: PublicId::new(IdKind::User),
        email: email.to_owned(),
        email_verified: true,
        display_name: name
            .and_then(|n| cobordum_domain::identity::normalize_display_name(n).ok())
            .unwrap_or_else(|| email.to_owned()),
        created_at: now,
        updated_at: now,
    }
}
