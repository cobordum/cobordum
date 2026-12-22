use super::*;

impl AuthOrgService {
    async fn mint_oauth_access_token(
        &self,
        grant: &StoredResource,
        user_id: PublicId,
        client_id: &str,
        scope: &str,
    ) -> DomainResult<serde_json::Value> {
        let now = self.deps.clock.now();
        OAuthScope::parse(scope)?;
        let mut tx = self.deps.resources.begin_resource_write().await?;
        lock_user(&mut *tx, user_id).await?;
        if grant.kind == KIND_DEVICE_FLOW {
            let credential = tx
                .lock(KIND_CREDENTIAL, &user_id.encode())
                .await?
                .ok_or_else(|| DomainError::unauthorized("missing device flow credential"))?;
            if grant.payload["generation"] != credential.payload["generation"] {
                return Err(DomainError::unauthorized(
                    "device authorization has expired",
                ));
            }
        }
        self.consume_code(&mut *tx, grant).await?;
        let ttl_secs: i64 = 3600;
        let expires_at = now + Duration::seconds(ttl_secs);
        let entropy = self.deps.ids.random_bytes(96);
        let secret = encode_unbiased_secret_from_entropy(&entropy)?;
        let raw_token = format_bearer_token(BearerTokenKind::Oauth, &secret)?;
        let token_hash = hash_token_sha256(&raw_token);
        let tok_id = self.deps.ids.next_uuid().to_string();
        tx.insert(&StoredResource {
            id: tok_id.clone(),
            org_id: None,
            project_id: None,
            parent_id: Some(user_id.encode()),
            kind: KIND_OAUTH_TOKEN.to_owned(),
            name: Some(token_hash),
            state: Some("active".to_owned()),
            payload: serde_json::json!({
                "id": tok_id,
                "user_id": user_id.encode(),
                "client_id": client_id,
                "scope": scope,
                "expires_at": expires_at.to_rfc3339(),
                "last_used_at": null,
            }),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        })
        .await?;
        tx.commit().await?;
        Ok(serde_json::json!({
            "access_token": raw_token,
            "token_type": "Bearer",
            "expires_in": ttl_secs,
            "scope": scope,
        }))
    }

    pub async fn create_device_flow(
        &self,
        client_id: &str,
        scope: &str,
    ) -> DomainResult<serde_json::Value> {
        let now = self.deps.clock.now();
        OAuthScope::parse(scope)?;
        let expires_in = 600i64;
        let device_code = hex::encode(self.deps.ids.random_bytes(32));
        let device_hash = hash_token_sha256(&device_code);
        let raw_uc = self.deps.ids.random_bytes(8);
        const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
        let chars: String = raw_uc
            .iter()
            .map(|b| ALPHABET[usize::from(*b) % ALPHABET.len()] as char)
            .collect();
        let user_code = format!("{}-{}", &chars[..4], &chars[4..]);
        let mut tx = self.deps.resources.begin_resource_write().await?;
        tx.insert_unique_name(&StoredResource {
            id: device_hash,
            org_id: None,
            project_id: None,
            parent_id: None,
            kind: KIND_DEVICE_FLOW.to_owned(),
            name: Some(user_code.clone()),
            state: Some("pending".to_owned()),
            payload: serde_json::json!({
                "client_id": client_id,
                "scope": scope,
                "user_code": user_code,
                "expires_at": (now + Duration::seconds(expires_in)).to_rfc3339(),
            }),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        })
        .await?;
        tx.commit().await?;
        let verification_uri = format!("{}/device", self.deps.config.public_url);
        Ok(serde_json::json!({
            "device_code": device_code,
            "user_code": user_code,
            "verification_uri": verification_uri,
            "verification_uri_complete": format!("{}/device?user_code={}", self.deps.config.public_url, user_code),
            "expires_in": expires_in,
            "interval": 5,
        }))
    }

    pub async fn authorize_device_flow(
        &self,
        ctx: &AuthContext,
        user_code: &str,
        approve: bool,
    ) -> DomainResult<()> {
        ctx.require_user()?;
        let norm_code = user_code.trim().to_ascii_uppercase();
        let mut tx = self.deps.resources.begin_resource_write().await?;
        let user = lock_user(&mut *tx, ctx.principal_id).await?;
        let filter = ResourceFilter {
            name: Some(&norm_code),
            ..Default::default()
        };
        let row = tx
            .list(KIND_DEVICE_FLOW, filter)
            .await?
            .pop()
            .ok_or_else(|| DomainError::not_found("device authorization code not found"))?;
        if self.expired(&row) {
            return Err(DomainError::new(
                cobordum_domain::error::ErrorCode::Gone,
                "device authorization code has expired",
            ));
        }
        if row.state.as_deref() != Some("pending") {
            return Err(DomainError::conflict(
                "device authorization code has already been processed",
            ));
        }
        let credential = tx
            .lock(KIND_CREDENTIAL, &user.id)
            .await?
            .ok_or_else(|| DomainError::unauthorized("missing account credentials"))?;
        let mut updated = row.clone();
        updated.state = Some(if approve { "authorized" } else { "denied" }.to_owned());
        updated.payload["user_id"] = user.id.into();
        updated.payload["generation"] = credential.payload["generation"].clone();
        updated.updated_at = self.deps.clock.now();
        tx.replace(&row, &updated).await?;
        tx.commit().await?;
        let _ = self
            .audit
            .record(
                None,
                None,
                Some(ctx.principal_id),
                AuditCategory::Auth,
                if approve {
                    "auth.device_flow_authorized"
                } else {
                    "auth.device_flow_denied"
                },
                None,
                AuditOutcome::Succeeded,
                Some("api"),
                serde_json::json!({"user_code": norm_code}),
            )
            .await;
        Ok(())
    }

    pub async fn exchange_device_token(
        &self,
        device_code: &str,
    ) -> DomainResult<serde_json::Value> {
        let hash = hash_token_sha256(device_code);
        let rec = self
            .deps
            .resources
            .get(KIND_DEVICE_FLOW, &hash)
            .await?
            .ok_or_else(|| DomainError::unauthorized("invalid or expired device_code"))?;
        if self.expired(&rec) {
            return Err(DomainError::new(
                cobordum_domain::error::ErrorCode::Gone,
                "expired_token",
            ));
        }
        match rec.state.as_deref() {
            Some("pending") => Err(DomainError::conflict("authorization_pending")),
            Some("denied") => {
                let _ = self
                    .deps
                    .resources
                    .hard_delete(KIND_DEVICE_FLOW, &hash)
                    .await;
                Err(DomainError::forbidden("access_denied"))
            }
            Some("authorized") => {
                let user_id_s = rec
                    .payload
                    .get("user_id")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| DomainError::internal("corrupt device flow record"))?;
                let user_id = PublicId::parse(IdKind::User, user_id_s)?;
                let client_id = rec
                    .payload
                    .get("client_id")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("cli");
                let scope = rec
                    .payload
                    .get("scope")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| DomainError::unauthorized("missing OAuth scope"))?;
                self.mint_oauth_access_token(&rec, user_id, client_id, scope)
                    .await
            }
            _ => Err(DomainError::unauthorized("invalid device flow state")),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_oauth_code(
        &self,
        ctx: &AuthContext,
        client_id: &str,
        redirect_uri: &str,
        code_challenge: &str,
        code_challenge_method: &str,
        scope: &str,
    ) -> DomainResult<String> {
        ctx.require_user()?;
        OAuthScope::parse(scope)?;
        cobordum_domain::identity::validate_indexed_text("client_id", client_id)?;
        if !code_challenge_method.eq_ignore_ascii_case("S256") {
            return Err(DomainError::validation(
                "only PKCE code_challenge_method=S256 is supported",
            ));
        }
        let challenge = code_challenge.trim();
        if !(43..=128).contains(&challenge.len()) {
            return Err(DomainError::validation(
                "PKCE code_challenge must be between 43 and 128 characters",
            ));
        }
        let parsed_redirect = url::Url::parse(redirect_uri)
            .map_err(|e| DomainError::validation(format!("invalid redirect_uri: {e}")))?;
        if parsed_redirect.fragment().is_some() {
            return Err(DomainError::validation(
                "redirect_uri must not contain a URL fragment",
            ));
        }
        let is_loopback_http = parsed_redirect.scheme() == "http"
            && matches!(
                parsed_redirect.host_str(),
                Some("localhost" | "127.0.0.1" | "::1" | "[::1]")
            );
        if parsed_redirect.scheme() != "https" && !is_loopback_http {
            return Err(DomainError::validation(
                "redirect_uri must use https:// (or http:// on loopback)",
            ));
        }
        let now = self.deps.clock.now();
        let raw_code = hex::encode(self.deps.ids.random_bytes(24));
        let code_hash = hash_token_sha256(&raw_code);
        let mut tx = self.deps.resources.begin_resource_write().await?;
        lock_user(&mut *tx, ctx.principal_id).await?;
        tx.insert(&StoredResource {
            id: code_hash,
            org_id: None,
            project_id: None,
            parent_id: Some(ctx.principal_id.encode()),
            kind: KIND_OAUTH_CODE.to_owned(),
            name: Some(client_id.to_owned()),
            state: Some("pending".to_owned()),
            payload: serde_json::json!({
                "user_id": ctx.principal_id.encode(),
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "scope": scope,
                "expires_at": (now + Duration::minutes(5)).to_rfc3339(),
            }),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        })
        .await?;
        tx.commit().await?;
        Ok(raw_code)
    }

    pub async fn exchange_oauth_code(
        &self,
        code: &str,
        client_id: &str,
        redirect_uri: &str,
        code_verifier: &str,
    ) -> DomainResult<serde_json::Value> {
        if !(43..=128).contains(&code_verifier.len()) {
            return Err(DomainError::validation(
                "PKCE code_verifier must be between 43 and 128 characters",
            ));
        }
        let code_hash = hash_token_sha256(code);
        let rec = self
            .deps
            .resources
            .get(KIND_OAUTH_CODE, &code_hash)
            .await?
            .ok_or_else(|| DomainError::unauthorized("invalid or expired authorization code"))?;
        if rec.state.as_deref() != Some("pending") || self.expired(&rec) {
            return Err(DomainError::unauthorized("authorization code has expired"));
        }
        let stored_client = rec
            .payload
            .get("client_id")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let stored_redirect = rec
            .payload
            .get("redirect_uri")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let stored_challenge = rec
            .payload
            .get("code_challenge")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        if stored_client != client_id || stored_redirect != redirect_uri {
            return Err(DomainError::unauthorized(
                "client_id or redirect_uri mismatch",
            ));
        }
        // Verify PKCE S256: BASE64URL-NO-PAD(SHA256(code_verifier)) == code_challenge
        let digest = Sha256::digest(code_verifier.as_bytes());
        let computed_challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest);
        if computed_challenge.len() != stored_challenge.len()
            || !bool::from(
                computed_challenge
                    .as_bytes()
                    .ct_eq(stored_challenge.as_bytes()),
            )
        {
            return Err(DomainError::unauthorized("PKCE code_verifier check failed"));
        }
        let user_id_s = rec
            .payload
            .get("user_id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| DomainError::internal("corrupt oauth code record"))?;
        if rec.parent_id.as_deref() != Some(user_id_s) {
            return Err(DomainError::unauthorized("invalid authorization code"));
        }
        let user_id = PublicId::parse(IdKind::User, user_id_s)?;
        let scope = rec
            .payload
            .get("scope")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| DomainError::unauthorized("missing OAuth scope"))?;
        self.mint_oauth_access_token(&rec, user_id, client_id, scope)
            .await
    }
}
