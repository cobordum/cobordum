use super::*;
use tokio::sync::Semaphore;

/// Each check fills 19 MiB of memory and a CPU core. An anonymous caller can
/// request one for any address, so bound them per process.
static PASSWORD_CHECKS: Semaphore = Semaphore::const_new(4);
const PASSWORD_CHECK_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

impl AuthOrgService {
    /// Take the same path whether or not the account has a password, or the
    /// response time reveals which addresses are registered.
    async fn check_password(&self, password: &str, hash: Option<String>) -> DomainResult<bool> {
        let permit = tokio::time::timeout(PASSWORD_CHECK_WAIT, PASSWORD_CHECKS.acquire())
            .await
            .map_err(|_| DomainError::rate_limited("sign-in is busy; try again later", 5))?
            .map_err(|e| DomainError::internal(e.to_string()))?;
        let service = self.clone();
        let password = password.to_owned();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let hasher = &service.deps.password_hasher;
            if let Some(hash) = hash {
                return hasher.verify_password(&password, &hash);
            }
            let decoy = match service.decoy_hash.get() {
                Some(hash) => hash,
                None => {
                    let hash = hasher.hash_password("no account uses this password")?;
                    service.decoy_hash.get_or_init(|| hash)
                }
            };
            hasher.verify_password(&password, decoy)?;
            Ok(false)
        })
        .await
        .map_err(|e| DomainError::internal(e.to_string()))?
    }

    pub async fn signup_request(&self, raw_email: &str) -> DomainResult<String> {
        if !self.deps.config.signup_enabled {
            return Err(DomainError::forbidden("signup is disabled"));
        }
        let email = normalize_email(raw_email)?;
        let token = hex::encode(self.deps.ids.random_bytes(24));
        let token_hash = hash_token_sha256(&token);
        let now = self.deps.clock.now();
        let mut tx = self.deps.resources.begin_resource_write().await?;
        tx.insert(&StoredResource {
            id: token_hash,
            org_id: None,
            project_id: None,
            parent_id: None,
            kind: KIND_VERIFY_TOKEN.to_owned(),
            name: Some(email.clone()),
            state: Some("pending".to_owned()),
            payload: serde_json::json!({
                "email": email,
                "purpose": "signup",
                "expires_at": (now + Duration::hours(1)).to_rfc3339(),
            }),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        })
        .await?;
        tx.commit().await?;
        let link = format!("{}/verify-email#token={token}", self.deps.config.public_url);
        self.deps
            .email
            .send_email(&email, "Verify your Cobordum account", &link)
            .await?;
        let _ = self
            .audit
            .record(
                None,
                None,
                None,
                AuditCategory::Auth,
                "auth.signup_requested",
                None,
                AuditOutcome::Succeeded,
                Some("api"),
                serde_json::json!({"email": email}),
            )
            .await;
        Ok(token)
    }

    pub async fn verify_signup_and_create_user(
        &self,
        token: &str,
        password: &str,
        display_name: &str,
    ) -> DomainResult<AuthSessionTokens> {
        if !self.deps.config.signup_enabled {
            return Err(DomainError::forbidden("signup is disabled"));
        }
        let rec = self.verification(token, "signup").await?;
        let email = rec.payload["email"]
            .as_str()
            .ok_or_else(|| DomainError::unauthorized("invalid verification token"))?;
        self.create_account(email, password, display_name, Some(&rec))
            .await
    }

    async fn verification(&self, token: &str, purpose: &str) -> DomainResult<StoredResource> {
        self.deps
            .resources
            .get(KIND_VERIFY_TOKEN, &hash_token_sha256(token))
            .await?
            .filter(|r| {
                r.payload["purpose"] == purpose
                    && r.state.as_deref() == Some("pending")
                    && !self.expired(r)
            })
            .ok_or_else(|| DomainError::unauthorized("invalid or expired verification token"))
    }

    /// The result and duration depend on whether the account exists. Never
    /// expose either to an anonymous caller.
    pub async fn request_password_reset(&self, raw_email: &str) -> DomainResult<Option<String>> {
        if !self.deps.config.password_reset_enabled {
            return Err(DomainError::forbidden("password reset is disabled"));
        }
        let email = normalize_email(raw_email)?;
        let Some(user_rec) = self
            .deps
            .resources
            .find_by_name(KIND_USER, None, None, &email)
            .await?
        else {
            // Do not leak whether email exists
            return Ok(None);
        };
        let token = hex::encode(self.deps.ids.random_bytes(24));
        let token_hash = hash_token_sha256(&token);
        let now = self.deps.clock.now();
        let mut tx = self.deps.resources.begin_resource_write().await?;
        if !tx
            .lock(KIND_USER, &user_rec.id)
            .await?
            .is_some_and(|r| r.name == user_rec.name && r.state.as_deref() == Some("active"))
        {
            return Ok(None);
        }
        tx.insert(&StoredResource {
            id: token_hash,
            org_id: None,
            project_id: None,
            parent_id: Some(user_rec.id.clone()),
            kind: KIND_VERIFY_TOKEN.to_owned(),
            name: Some(email.clone()),
            state: Some("pending".to_owned()),
            payload: serde_json::json!({
                "email": email,
                "user_id": user_rec.id,
                "purpose": "password_reset",
                "expires_at": (now + Duration::hours(1)).to_rfc3339(),
            }),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        })
        .await?;
        tx.commit().await?;
        let link = format!(
            "{}/reset-password#token={token}",
            self.deps.config.public_url
        );
        self.deps
            .email
            .send_email(&email, "Reset your Cobordum password", &link)
            .await?;
        let _ = self
            .audit
            .record(
                None,
                None,
                PublicId::parse_any(&user_rec.id).ok(),
                AuditCategory::Auth,
                "auth.password_reset_requested",
                Some(user_rec.id),
                AuditOutcome::Succeeded,
                Some("api"),
                serde_json::json!({"email": email}),
            )
            .await;
        Ok(Some(token))
    }

    pub async fn confirm_password_reset(
        &self,
        token: &str,
        new_password: &str,
    ) -> DomainResult<()> {
        if !self.deps.config.password_reset_enabled {
            return Err(DomainError::forbidden("password reset is disabled"));
        }
        let rec = self.verification(token, "password_reset").await?;
        let invalid = || DomainError::unauthorized("invalid or expired password reset token");
        let user_id_s = rec.parent_id.as_deref().ok_or_else(invalid)?.to_owned();
        let uid = PublicId::parse(IdKind::User, &user_id_s).map_err(|_| invalid())?;
        let email = rec.payload["email"].as_str().ok_or_else(invalid)?;
        validate_password_policy(new_password, email)?;
        // Hash outside the transaction, then verify every assumption again
        // while holding the same account lock taken by login and token minting.
        let pw_hash = self.deps.password_hasher.hash_password(new_password)?;
        let mut tx = self.deps.resources.begin_resource_write().await?;
        let account = lock_user(&mut *tx, uid).await?;
        if account.name.as_deref() != Some(email)
            || rec.payload["user_id"] != user_id_s
            || tx.lock(KIND_VERIFY_TOKEN, &rec.id).await?.as_ref() != Some(&rec)
            || self.expired(&rec)
        {
            return Err(invalid());
        }
        let credential = tx
            .lock(KIND_CREDENTIAL, &user_id_s)
            .await?
            .ok_or_else(invalid)?;
        let now = self.deps.clock.now();
        let mut updated = credential.clone();
        updated.payload =
            serde_json::json!({"password_hash": pw_hash, "generation": self.deps.ids.next_uuid()});
        updated.updated_at = now;
        tx.replace(&credential, &updated).await?;
        // This consumes every pending reset for the account. Device grants
        // issued before the reset also lose their credential generation.
        let filter = ResourceFilter {
            parent_id: Some(&user_id_s),
            ..Default::default()
        };
        for kind in [
            KIND_VERIFY_TOKEN,
            KIND_SESSION,
            KIND_OAUTH_CODE,
            KIND_OAUTH_TOKEN,
        ] {
            remove_rows(&mut *tx, kind, filter, now).await?;
        }
        tx.commit().await?;
        let _ = self
            .audit
            .record(
                None,
                None,
                PublicId::parse_any(&user_id_s).ok(),
                AuditCategory::Auth,
                "auth.password_reset_completed",
                Some(user_id_s),
                AuditOutcome::Succeeded,
                Some("api"),
                serde_json::json!({}),
            )
            .await;
        Ok(())
    }

    /// Direct user creation helper (used by verify_signup and local dev bootstrap/tests).
    pub async fn create_user_with_password(
        &self,
        raw_email: &str,
        password: &str,
        display_name: &str,
    ) -> DomainResult<AuthSessionTokens> {
        self.create_account(raw_email, password, display_name, None)
            .await
    }

    async fn create_account(
        &self,
        raw_email: &str,
        password: &str,
        display_name: &str,
        verification: Option<&StoredResource>,
    ) -> DomainResult<AuthSessionTokens> {
        let email = normalize_email(raw_email)?;
        validate_password_policy(password, &email)?;
        let now = self.deps.clock.now();
        let user_id = PublicId::new(IdKind::User);
        let user = User {
            id: user_id,
            email: email.clone(),
            email_verified: true,
            display_name: if display_name.trim().is_empty() {
                email.clone()
            } else {
                display_name.trim().to_owned()
            },
            created_at: now,
            updated_at: now,
        };
        let pw_hash = self.deps.password_hasher.hash_password(password)?;
        let mut tx = self.deps.resources.begin_resource_write().await?;
        if let Some(row) = verification {
            self.consume_code(&mut *tx, row).await?;
        }
        tx.insert_unique_name(&StoredResource {
            id: user_id.encode(),
            org_id: None,
            project_id: None,
            parent_id: None,
            kind: KIND_USER.to_owned(),
            name: Some(email.clone()),
            state: Some("active".to_owned()),
            payload: serde_json::to_value(&user)
                .map_err(|e| DomainError::internal(e.to_string()))?,
            created_at: now,
            updated_at: now,
            deleted_at: None,
        })
        .await?;
        tx.insert(&StoredResource {
            id: user_id.encode(),
            org_id: None,
            project_id: None,
            parent_id: None,
            kind: KIND_CREDENTIAL.to_owned(),
            name: Some(email),
            state: Some("active".to_owned()),
            payload: serde_json::json!({"password_hash": pw_hash}),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        })
        .await?;

        let tokens = self.issue_browser_session(&mut *tx, user).await?;
        tx.commit().await?;
        let _ = self
            .audit
            .record(
                None,
                None,
                Some(user_id),
                AuditCategory::Auth,
                "auth.user_created",
                Some(user_id.encode()),
                AuditOutcome::Succeeded,
                Some("api"),
                serde_json::json!({}),
            )
            .await;
        Ok(tokens)
    }

    pub async fn login(&self, raw_email: &str, password: &str) -> DomainResult<AuthSessionTokens> {
        let invalid = || DomainError::unauthorized("invalid email or password");
        let email = normalize_email(raw_email)?;
        let user = self
            .deps
            .resources
            .find_by_name(KIND_USER, None, None, &email)
            .await?;
        // Look up a credential even for an unknown address.
        let id = user.as_ref().map_or("", |row| row.id.as_str());
        let credential = self.deps.resources.get(KIND_CREDENTIAL, id).await?;
        let hash = credential
            .as_ref()
            .and_then(|row| row.payload["password_hash"].as_str())
            .filter(|hash| !hash.is_empty())
            .map(str::to_owned);
        let verified = self.check_password(password, hash).await?;
        let (Some(user_rec), Some(cred_rec)) = (user, credential) else {
            return Err(invalid());
        };
        if !verified {
            let _ = self
                .audit
                .record(
                    None,
                    None,
                    PublicId::parse_any(&user_rec.id).ok(),
                    AuditCategory::Auth,
                    "auth.login_failed",
                    Some(user_rec.id.clone()),
                    AuditOutcome::Denied,
                    Some("api"),
                    serde_json::json!({}),
                )
                .await;
            return Err(invalid());
        }
        let uid = PublicId::parse(IdKind::User, &user_rec.id)?;
        let mut tx = self.deps.resources.begin_resource_write().await?;
        let account = lock_user(&mut *tx, uid).await?;
        if account.name.as_deref() != Some(&email)
            || cred_rec.state.as_deref() != Some("active")
            || tx.lock(KIND_CREDENTIAL, &account.id).await?.as_ref() != Some(&cred_rec)
        {
            return Err(invalid());
        }
        let user: User = deserialize(&account)?;
        let tokens = self.issue_browser_session(&mut *tx, user.clone()).await?;
        tx.commit().await?;
        let _ = self
            .audit
            .record(
                None,
                None,
                Some(user.id),
                AuditCategory::Auth,
                "auth.login",
                Some(user.id.encode()),
                AuditOutcome::Succeeded,
                Some("api"),
                serde_json::json!({}),
            )
            .await;
        Ok(tokens)
    }

    async fn issue_browser_session(
        &self,
        tx: &mut dyn ResourceWritePort,
        user: User,
    ) -> DomainResult<AuthSessionTokens> {
        let now = self.deps.clock.now();
        let session_token = hex::encode(self.deps.ids.random_bytes(32));
        let csrf_token = hex::encode(self.deps.ids.random_bytes(24));
        let session_hash = hash_token_sha256(&session_token);
        let csrf_hash = hash_token_sha256(&csrf_token);
        tx.insert(&StoredResource {
            id: session_hash,
            org_id: None,
            project_id: None,
            parent_id: Some(user.id.encode()),
            kind: KIND_SESSION.to_owned(),
            name: None,
            state: Some("active".to_owned()),
            payload: serde_json::json!({
                "user_id": user.id.encode(),
                "csrf_token_hash": csrf_hash,
                "expires_at": (now + Duration::days(30)).to_rfc3339(),
            }),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        })
        .await?;
        Ok(AuthSessionTokens {
            user,
            session_token,
            csrf_token,
        })
    }

    pub async fn create_pat(
        &self,
        ctx: &AuthContext,
        name: &str,
    ) -> DomainResult<(PersonalAccessToken, String)> {
        ctx.require_browser_session()?;
        let now = self.deps.clock.now();
        let pat_id = PublicId::new(IdKind::PersonalAccessToken);
        let entropy = self.deps.ids.random_bytes(96);
        let secret = encode_unbiased_secret_from_entropy(&entropy)?;
        let raw_token = format_bearer_token(BearerTokenKind::Pat, &secret)?;
        let token_hash = hash_token_sha256(&raw_token);
        let pat = PersonalAccessToken {
            id: pat_id,
            user_id: ctx.principal_id,
            name: resource_name(name)?,
            created_at: now,
            last_used_at: None,
            revoked_at: None,
        };
        let mut tx = self.deps.resources.begin_resource_write().await?;
        lock_user(&mut *tx, ctx.principal_id).await?;
        tx.insert(&StoredResource {
            id: pat_id.encode(),
            org_id: None,
            project_id: None,
            parent_id: Some(ctx.principal_id.encode()),
            kind: KIND_PAT.to_owned(),
            name: Some(token_hash),
            state: Some("active".to_owned()),
            payload: serde_json::to_value(&pat)
                .map_err(|e| DomainError::internal(e.to_string()))?,
            created_at: now,
            updated_at: now,
            deleted_at: None,
        })
        .await?;
        tx.commit().await?;
        let _ = self
            .audit
            .record(
                None,
                None,
                Some(ctx.principal_id),
                AuditCategory::Auth,
                "auth.pat_created",
                Some(pat_id.encode()),
                AuditOutcome::Succeeded,
                Some("api"),
                serde_json::json!({"name": pat.name}),
            )
            .await;
        Ok((pat, raw_token))
    }

    pub async fn list_pats(&self, ctx: &AuthContext) -> DomainResult<Vec<PersonalAccessToken>> {
        ctx.require_user()?;
        let rows = self
            .deps
            .resources
            .list(
                KIND_PAT,
                None,
                None,
                Some(&ctx.principal_id.encode()),
                false,
            )
            .await?;
        rows.into_iter()
            .map(|r| {
                serde_json::from_value(r.payload).map_err(|e| DomainError::internal(e.to_string()))
            })
            .collect()
    }

    pub async fn revoke_pat(
        &self,
        ctx: &AuthContext,
        pat_id: PublicId,
    ) -> DomainResult<PersonalAccessToken> {
        ctx.require_user()?;
        let mut tx = self.deps.resources.begin_resource_write().await?;
        lock_user(&mut *tx, ctx.principal_id).await?;
        let rec = tx
            .lock(KIND_PAT, &pat_id.encode())
            .await?
            .filter(|r| r.parent_id.as_deref() == Some(&ctx.principal_id.encode()))
            .ok_or_else(|| DomainError::not_found("PAT not found"))?;
        let mut pat: PersonalAccessToken = deserialize(&rec)?;
        if pat.id != pat_id || pat.user_id != ctx.principal_id {
            return Err(DomainError::not_found("PAT not found"));
        }
        let now = self.deps.clock.now();
        pat.revoked_at = Some(now);
        tx.remove(&rec, now).await?;
        tx.commit().await?;
        let _ = self
            .audit
            .record(
                None,
                None,
                Some(ctx.principal_id),
                AuditCategory::Auth,
                "auth.pat_revoked",
                Some(pat_id.encode()),
                AuditOutcome::Succeeded,
                Some("api"),
                serde_json::json!({}),
            )
            .await;
        Ok(pat)
    }

    pub async fn logout_session(&self, session_token: &str) -> DomainResult<()> {
        let hash = hash_token_sha256(session_token);
        let _ = self.deps.resources.hard_delete(KIND_SESSION, &hash).await?;
        Ok(())
    }

    /// M4: Mints an AEAD-sealed stateless CSRF token bound to a principal/session ID & expiry.
    pub fn issue_stateless_csrf_token(
        &self,
        principal_id: PublicId,
        ttl_seconds: i64,
    ) -> DomainResult<String> {
        let expires_at = self.deps.clock.now().timestamp() + ttl_seconds.clamp(60, 86_400);
        let payload = serde_json::json!({
            "sub": principal_id.encode(),
            "exp": expires_at,
            "nonce": hex::encode(self.deps.ids.random_bytes(12)),
        });
        let bytes =
            serde_json::to_vec(&payload).map_err(|e| DomainError::internal(e.to_string()))?;
        self.deps
            .secret_crypto
            .seal_stateless_token("csrf-v1", &bytes)
    }

    /// M4: Unseals and verifies a stateless CSRF token bound to `expected_principal_id`.
    pub fn verify_stateless_csrf_token(
        &self,
        expected_principal_id: PublicId,
        token: &str,
    ) -> DomainResult<()> {
        let plaintext = self
            .deps
            .secret_crypto
            .unseal_stateless_token("csrf-v1", token)
            .map_err(|_| {
                DomainError::new(
                    cobordum_domain::error::ErrorCode::CsrfCheckFailed,
                    "invalid stateless CSRF token",
                )
            })?;
        let val: serde_json::Value = serde_json::from_slice(&plaintext).map_err(|_| {
            DomainError::new(
                cobordum_domain::error::ErrorCode::CsrfCheckFailed,
                "corrupt stateless CSRF token",
            )
        })?;
        let sub = val
            .get("sub")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let exp = val
            .get("exp")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0);
        let expected_sub = expected_principal_id.encode();
        if sub.len() != expected_sub.len()
            || !bool::from(sub.as_bytes().ct_eq(expected_sub.as_bytes()))
        {
            return Err(DomainError::new(
                cobordum_domain::error::ErrorCode::CsrfCheckFailed,
                "CSRF token principal mismatch",
            ));
        }
        if self.deps.clock.now().timestamp() >= exp {
            return Err(DomainError::new(
                cobordum_domain::error::ErrorCode::CsrfCheckFailed,
                "CSRF token has expired",
            ));
        }
        Ok(())
    }
}
