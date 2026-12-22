//! Authenticate provider callbacks before selecting a tenant, authorizing a
//! permission decision or admitting untrusted input.
use super::*;
use cobordum_domain::interaction::AgentInteractionKind;
use serde_json::Value;

fn verify_slack_hmac(
    headers: &HeaderMap,
    body: &[u8],
    secret: &str,
    now_unix: i64,
) -> DomainResult<()> {
    let ts_str = headers
        .get("x-slack-request-timestamp")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| DomainError::unauthorized("missing X-Slack-Request-Timestamp"))?;
    let ts: i64 = ts_str
        .parse()
        .map_err(|_| DomainError::unauthorized("invalid X-Slack-Request-Timestamp"))?;
    if now_unix.abs_diff(ts) > 300 {
        return Err(DomainError::unauthorized(
            "Slack webhook timestamp skew exceeded 5 minutes",
        ));
    }
    let sig_hdr = headers
        .get("x-slack-signature")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("v0="))
        .ok_or_else(|| DomainError::unauthorized("missing or malformed X-Slack-Signature"))?;
    let provided = hex::decode(sig_hdr)
        .map_err(|_| DomainError::unauthorized("invalid hex in X-Slack-Signature"))?;
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .map_err(|_| DomainError::internal("invalid HMAC key"))?;
    mac.update(format!("v0:{ts_str}:").as_bytes());
    mac.update(body);
    let expected = mac.finalize().into_bytes();
    if !bool::from(expected.as_slice().ct_eq(&provided)) {
        return Err(DomainError::unauthorized("invalid Slack webhook signature"));
    }
    Ok(())
}

fn verify_github_hmac(headers: &HeaderMap, body: &[u8], secret: &str) -> DomainResult<()> {
    let sig_hdr = headers
        .get("x-hub-signature-256")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("sha256="))
        .ok_or_else(|| DomainError::unauthorized("missing or malformed X-Hub-Signature-256"))?;
    let provided = hex::decode(sig_hdr)
        .map_err(|_| DomainError::unauthorized("invalid hex in X-Hub-Signature-256"))?;
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .map_err(|_| DomainError::internal("invalid HMAC key"))?;
    mac.update(body);
    let expected = mac.finalize().into_bytes();
    if !bool::from(expected.as_slice().ct_eq(&provided)) {
        return Err(DomainError::unauthorized(
            "invalid GitHub webhook signature",
        ));
    }
    Ok(())
}

fn verify_discord_ed25519(
    headers: &HeaderMap,
    body: &[u8],
    pub_hex: &str,
    now_unix: i64,
) -> DomainResult<()> {
    let sig_hex = headers
        .get("x-signature-ed25519")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| DomainError::unauthorized("missing X-Signature-Ed25519"))?;
    let ts = headers
        .get("x-signature-timestamp")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| DomainError::unauthorized("missing X-Signature-Timestamp"))?;
    let ts_secs: i64 = ts
        .parse()
        .map_err(|_| DomainError::unauthorized("invalid X-Signature-Timestamp"))?;
    if now_unix.abs_diff(ts_secs) > 300 {
        return Err(DomainError::unauthorized(
            "Discord webhook timestamp skew exceeded 5 minutes",
        ));
    }
    let pk_bytes: [u8; 32] = hex::decode(pub_hex.trim())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| DomainError::internal("invalid Discord Ed25519 public key hex"))?;
    let sig_bytes: [u8; 64] = hex::decode(sig_hex.trim())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| DomainError::unauthorized("invalid Discord Ed25519 signature hex"))?;
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|_| DomainError::internal("invalid Discord Ed25519 public key"))?;
    let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);
    let mut msg = Vec::with_capacity(ts.len() + body.len());
    msg.extend_from_slice(ts.as_bytes());
    msg.extend_from_slice(body);
    vk.verify_strict(&msg, &sig)
        .map_err(|_| DomainError::unauthorized("invalid Discord interaction signature"))
}

async fn load_connected_integrations(
    app: &Application,
    kind: IntegrationKind,
) -> DomainResult<Vec<Integration>> {
    let rows = app
        .deps
        .resources
        .list(KIND_INTEGRATION, None, None, None, false)
        .await?;
    Ok(rows
        .into_iter()
        .filter_map(|r| serde_json::from_value::<Integration>(r.payload).ok())
        .filter(|itg| itg.enabled && itg.connected && itg.kind == kind)
        .collect())
}

async fn resolve_integration_secret_field(
    app: &Application,
    itg: &Integration,
    field_names: &[&str],
) -> Option<String> {
    if let Some(sec_id) = itg.credential_secret_id {
        let credentials = unpack_credentials(
            app.secret_skill_memory
                .decrypt_project_accessible_secret(itg.org_id, itg.project_id, sec_id)
                .await
                .ok()?,
        );
        if let Some(value) = field_names
            .iter()
            .find_map(|name| credentials.get(*name).filter(|s| !s.trim().is_empty()))
        {
            return Some(value.clone());
        }
        // Only a public Discord verification key can accompany encrypted
        // credentials in public settings. Other fields must resolve exactly.
        if itg.kind != IntegrationKind::DiscordThread {
            return None;
        }
    }
    for name in field_names {
        if let Some(val) = itg
            .settings
            .get(*name)
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.trim().is_empty())
        {
            return Some(val.to_owned());
        }
    }
    None
}

fn has_per_integration_secret(itg: &Integration, field_names: &[&str]) -> bool {
    if itg.credential_secret_id.is_some() {
        return true;
    }
    field_names.iter().any(|name| {
        itg.settings
            .get(*name)
            .and_then(serde_json::Value::as_str)
            .is_some_and(|s| !s.trim().is_empty())
    })
}

/// Fail-closed decision parser: returns `Some(true)` ONLY for explicit approval tokens,
/// `Some(false)` for explicit denial tokens, and `None` for empty/ambiguous strings.
fn parse_explicit_approval_decision(raw: &str) -> Option<bool> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    let first_tok = lower.split(':').next().unwrap_or("");
    match first_tok {
        "approve" | "approved" | "allow" | "allowed" | "yes" => Some(true),
        "deny" | "denied" | "reject" | "rejected" | "no" => Some(false),
        _ => None,
    }
}

/// A stored presentation can authorize a callback only in that conversation.
/// Legacy dashboard-created interactions have no captured destination.
fn matches_destination(itg: &Integration, dest: &Value, body: &Value) -> bool {
    if dest["integration_id"] != itg.id.encode()
        || dest["integration_kind"] != serde_json::json!(itg.kind)
    {
        return false;
    }
    let Ok((kind, key)) = itg.kind.conversation_key(&dest["conversation"]) else {
        return false;
    };
    match itg.kind {
        IntegrationKind::SlackThread => {
            let Some(channel) = body.pointer("/channel/id").and_then(Value::as_str) else {
                return false;
            };
            if kind == "thread" {
                body.pointer("/message/thread_ts")
                    .or_else(|| body.pointer("/message/ts"))
                    .and_then(Value::as_str)
                    .is_some_and(|ts| format!("{channel}:{ts}") == key)
            } else {
                channel == key
            }
        }
        IntegrationKind::DiscordThread => body["channel_id"] == key,
        IntegrationKind::GithubPr => false,
    }
}

async fn try_resolve_interaction_from_webhook(
    app: &Application,
    integrations: &[Integration],
    callback: &Value,
    interaction_id: PublicId,
    decision_raw: &str,
    external_user_id: Option<&str>,
    reason: Option<String>,
) -> DomainResult<Option<bool>> {
    let Some(approved) = parse_explicit_approval_decision(decision_raw) else {
        return Ok(None);
    };
    let Some(int_rec) = app
        .deps
        .resources
        .get(KIND_INTERACTION, &interaction_id.encode())
        .await?
    else {
        return Ok(None);
    };
    let interaction: AgentInteraction = serde_json::from_value(int_rec.payload)
        .map_err(|e| DomainError::internal(e.to_string()))?;
    if interaction.state != AgentInteractionState::Open
        || interaction.interaction_kind != AgentInteractionKind::Permission
        || interaction.id != interaction_id
        || int_rec.project_id.as_deref() != Some(&interaction.project_id.encode())
        || int_rec.parent_id.as_deref() != Some(&interaction.agent_id.encode())
    {
        return Ok(None);
    }
    let ext_uid = external_user_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            DomainError::forbidden(
                "external webhook user identity is required to resolve interactions",
            )
        })?;
    // Actor metadata is supplied by external clients. It conveys no approval authority.
    let mut candidates = integrations.iter().filter(|itg| {
        int_rec.org_id.as_deref() == Some(&itg.org_id.encode())
            && itg.project_id == interaction.project_id
            && interaction
                .destination
                .as_ref()
                .is_none_or(|dest| matches_destination(itg, dest, callback))
    });
    let Some(matching_itg) = candidates.next() else {
        return Ok(None);
    };
    if candidates.next().is_some() {
        return Err(DomainError::forbidden(
            "ambiguous integration for permission decision",
        ));
    }
    let allowlisted = matching_itg.settings["allowed_approver_ids"]
        .as_array()
        .is_some_and(|ids| ids.iter().any(|id| id.as_str() == Some(ext_uid)));
    let uid = matching_itg
        .approvers_user_id
        .filter(|id| allowlisted && id.kind() == IdKind::User)
        .ok_or_else(|| {
            DomainError::forbidden(
                "external webhook user is not an authorized interaction approver",
            )
        })?;
    if !app
        .deps
        .resources
        .get(KIND_INTEGRATION, &matching_itg.id.encode())
        .await?
        .is_some_and(|row| matching_itg.matches_snapshot(&row.payload))
    {
        return Ok(None);
    }
    let operator_ctx = app
        .auth_org
        .build_auth_context(PrincipalKind::User, uid, false)
        .await?;

    operator_ctx.require_project(
        matching_itg.org_id,
        matching_itg.project_id,
        Action::ProjectManage,
    )?;
    let resolution = InteractionResolution {
        answers: vec![InteractionAnswer {
            option_indices: vec![if approved { 0 } else { 1 }],
            text: if approved { None } else { reason },
        }],
    };
    let _ = app
        .agent_runtime
        .resolve_interaction(
            &operator_ctx,
            matching_itg.org_id,
            matching_itg.project_id,
            interaction.agent_id,
            interaction_id,
            resolution,
        )
        .await?;
    Ok(Some(approved))
}

/// A global key authorizes only integrations that have no dedicated key.
/// An unavailable credential must not enable an unsigned fallback.
async fn authenticate_provider(
    app: &Application,
    connected: Vec<Integration>,
    keys: &[&str],
    env_key: &str,
    allow_unsigned_dev: bool,
    verify: impl Fn(&str) -> DomainResult<()>,
) -> DomainResult<Vec<Integration>> {
    let mut matched = Vec::new();
    let mut shared = Vec::new();
    let mut dedicated = false;
    for itg in connected {
        if has_per_integration_secret(&itg, keys) {
            dedicated = true;
            if let Some(key) = resolve_integration_secret_field(app, &itg, keys).await
                && verify(&key).is_ok()
            {
                matched.push(itg);
            }
        } else {
            shared.push(itg);
        }
    }
    let global = std::env::var(env_key).ok().filter(|v| !v.trim().is_empty());
    if let Some(key) = global {
        match verify(&key) {
            Ok(()) => matched.extend(shared),
            Err(err) if matched.is_empty() => return Err(err),
            Err(_) => {}
        }
    } else if matched.is_empty() {
        if dedicated || !allow_unsigned_dev || !app.deps.config.allow_insecure_dev_defaults {
            return Err(DomainError::unauthorized("no matching provider signature"));
        }
        return Ok(shared);
    }
    Ok(matched)
}

async fn authenticate_slack_webhook(
    app: &Application,
    headers: &HeaderMap,
    raw_body: &[u8],
    allow_unsigned_dev: bool,
) -> DomainResult<Vec<Integration>> {
    let now = app.deps.clock.now().timestamp();
    let integrations = load_connected_integrations(app, IntegrationKind::SlackThread).await?;
    authenticate_provider(
        app,
        integrations,
        &["signing_secret"],
        "SLACK_SIGNING_SECRET",
        allow_unsigned_dev,
        |secret| verify_slack_hmac(headers, raw_body, secret, now),
    )
    .await
}

pub(super) async fn slack_events_webhook(
    State(app): State<Application>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> ApiResult<Json<serde_json::Value>> {
    let mut matched_integrations =
        authenticate_slack_webhook(&app, &headers, &raw_body, true).await?;
    let body: serde_json::Value = serde_json::from_slice(&raw_body)
        .map_err(|e| DomainError::validation(format!("invalid JSON body: {e}")))?;
    if body.get("type").and_then(serde_json::Value::as_str) == Some("url_verification")
        && let Some(challenge) = body.get("challenge").and_then(serde_json::Value::as_str)
    {
        return Ok(Json(serde_json::json!({"challenge": challenge})));
    }

    matched_integrations.retain(|i| matches_slack_team(i, &body));
    let mut dispatched = 0usize;
    if let Some(ev) = body.get("event") {
        let ev_type = ev
            .get("type")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("message");
        let channel = ev
            .get("channel")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let thread_ts = ev
            .get("thread_ts")
            .or_else(|| ev.get("ts"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let msg_ts = ev
            .get("ts")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.trim().is_empty());
        let text = ev
            .get("text")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        // Dedup key: prefer top-level/event `event_id`, then per-message `ts` (NEVER `thread_ts`), then SHA-256 of raw body
        let event_id = body
            .get("event_id")
            .or_else(|| ev.get("event_id"))
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
            .or_else(|| msg_ts.map(|ts| format!("slack:{channel}:{ts}")))
            .unwrap_or_else(|| format!("slack:sha256:{}", hex::encode(Sha256::digest(&raw_body))));
        let mapped_kind = match ev_type {
            "app_mention" | "message" => "message",
            other => other,
        };
        let mut conv_keys = Vec::new();
        if !channel.is_empty() {
            conv_keys.push(channel.to_owned());
            if !thread_ts.is_empty() {
                conv_keys.push(format!("{channel}:{thread_ts}"));
            }
        }
        let formatted = if let Some(user) = ev.get("user").and_then(serde_json::Value::as_str) {
            format!("[Slack {channel} by {user}]: {text}")
        } else {
            format!("[Slack {channel}]: {text}")
        };
        dispatched = app
            .agent_runtime
            .dispatch_integration_event(
                &matched_integrations,
                mapped_kind,
                &conv_keys,
                &event_id,
                &formatted,
            )
            .await?;
    }

    Ok(Json(
        serde_json::json!({"ok": true, "dispatched": dispatched}),
    ))
}

pub(super) async fn slack_actions_webhook(
    State(app): State<Application>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> ApiResult<Json<serde_json::Value>> {
    let mut matched_integrations =
        authenticate_slack_webhook(&app, &headers, &raw_body, false).await?;
    let parsed_raw = parse_json_or_form_body(&headers, &raw_body)?;
    let body = if let Some(payload_str) = parsed_raw
        .get("payload")
        .and_then(serde_json::Value::as_str)
    {
        serde_json::from_str::<serde_json::Value>(payload_str)
            .map_err(|e| DomainError::validation(format!("invalid Slack payload JSON: {e}")))?
    } else {
        parsed_raw
    };

    matched_integrations.retain(|i| matches_slack_team(i, &body));
    // Check for interactive approval action referencing an AgentInteraction (`int_...`)
    let first_action = body
        .get("actions")
        .and_then(serde_json::Value::as_array)
        .and_then(|a| a.first());
    let action_id = first_action
        .and_then(|a| a.get("action_id"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let action_value = first_action
        .and_then(|a| a.get("value"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");

    let parsed_val_json = serde_json::from_str::<serde_json::Value>(action_value).ok();
    let candidate_int_id = body
        .get("interaction_id")
        .and_then(serde_json::Value::as_str)
        .or_else(|| {
            parsed_val_json
                .as_ref()
                .and_then(|v| v.get("interaction_id"))
                .and_then(serde_json::Value::as_str)
        })
        .or_else(|| action_id.split(':').find(|p| p.starts_with("int_")))
        .or_else(|| action_value.starts_with("int_").then_some(action_value));

    if let Some(int_str) = candidate_int_id
        && let Ok(int_id) = PublicId::parse(IdKind::AgentInteraction, int_str)
    {
        let decision_str = parsed_val_json
            .as_ref()
            .and_then(|v| v.get("decision"))
            .and_then(serde_json::Value::as_str)
            .or_else(|| body.get("decision").and_then(serde_json::Value::as_str))
            .unwrap_or(action_id);
        let external_user_id = body
            .pointer("/user/id")
            .or_else(|| body.get("user_id"))
            .and_then(serde_json::Value::as_str);
        let reason = parsed_val_json
            .as_ref()
            .and_then(|v| v.get("reason"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        let resolved = try_resolve_interaction_from_webhook(
            &app,
            &matched_integrations,
            &body,
            int_id,
            decision_str,
            external_user_id,
            reason,
        )
        .await?;
        return Ok(Json(serde_json::json!({
            "ok": true,
            "interaction_resolved": resolved.is_some(),
            "interaction_id": int_id.encode(),
            "approved": resolved,
        })));
    }

    let channel = body
        .pointer("/channel/id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let trigger_id = body
        .get("trigger_id")
        .or_else(|| body.get("action_ts"))
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| {
            format!(
                "slack_action:sha256:{}",
                hex::encode(Sha256::digest(&raw_body))
            )
        });
    let conv_keys = if channel.is_empty() {
        Vec::new()
    } else {
        vec![channel.to_owned()]
    };
    let text = if !action_value.is_empty() {
        format!("[Slack action {action_id}]: {action_value}")
    } else if !action_id.is_empty() {
        format!("[Slack action]: {action_id}")
    } else {
        String::new()
    };
    let dispatched = app
        .agent_runtime
        .dispatch_integration_event(
            &matched_integrations,
            "message",
            &conv_keys,
            &trigger_id,
            &text,
        )
        .await?;

    Ok(Json(
        serde_json::json!({"ok": true, "dispatched": dispatched}),
    ))
}

pub(super) async fn discord_interactions_webhook(
    State(app): State<Application>,
    Path(app_id): Path<String>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> ApiResult<Json<serde_json::Value>> {
    let now_unix = app.deps.clock.now().timestamp();
    let connected: Vec<Integration> =
        load_connected_integrations(&app, IntegrationKind::DiscordThread)
            .await?
            .into_iter()
            .filter(|itg| {
                itg.settings
                    .get("application_id")
                    .and_then(serde_json::Value::as_str)
                    == Some(app_id.as_str())
            })
            .collect();

    let matched = authenticate_provider(
        &app,
        connected,
        &["public_key", "discord_public_key"],
        "DISCORD_PUBLIC_KEY",
        false,
        |key| verify_discord_ed25519(&headers, &raw_body, key, now_unix),
    )
    .await?;
    let body: serde_json::Value = serde_json::from_slice(&raw_body)
        .map_err(|e| DomainError::validation(format!("invalid JSON body: {e}")))?;
    if body["application_id"].as_str() != Some(&app_id) {
        return Err(DomainError::unauthorized("Discord application mismatch").into());
    }
    if body.get("type").and_then(serde_json::Value::as_u64) == Some(1) {
        return Ok(Json(serde_json::json!({"type": 1})));
    }

    let custom_id = body
        .pointer("/data/custom_id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let candidate_int_id = body
        .pointer("/data/interaction_id")
        .and_then(serde_json::Value::as_str)
        .or_else(|| custom_id.split(':').find(|p| p.starts_with("int_")));

    if let Some(int_str) = candidate_int_id
        && let Ok(int_id) = PublicId::parse(IdKind::AgentInteraction, int_str)
    {
        let decision_str = body
            .pointer("/data/decision")
            .and_then(serde_json::Value::as_str)
            .unwrap_or(custom_id);
        let external_user_id = body
            .pointer("/member/user/id")
            .or_else(|| body.pointer("/user/id"))
            .and_then(serde_json::Value::as_str);
        let resolved = try_resolve_interaction_from_webhook(
            &app,
            &matched,
            &body,
            int_id,
            decision_str,
            external_user_id,
            None,
        )
        .await?;
        let msg = match resolved {
            Some(true) => "Interaction approved.",
            Some(false) => "Interaction denied.",
            None => "Interaction was not modified.",
        };
        return Ok(Json(serde_json::json!({
            "type": 4,
            "data": {
                "content": msg,
                "allowed_mentions": {"parse": []}
            }
        })));
    }

    let delivery_id = body
        .get("id")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("discord:sha256:{}", hex::encode(Sha256::digest(&raw_body))));
    let channel_id = body
        .get("channel_id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let conv_keys = if channel_id.is_empty() {
        Vec::new()
    } else {
        vec![channel_id.to_owned()]
    };
    let text = body
        .pointer("/data/options/0/value")
        .or_else(|| body.pointer("/data/content"))
        .or_else(|| body.pointer("/message/content"))
        .or_else(|| body.pointer("/data/name"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let formatted = if !text.is_empty() {
        format!("[Discord {channel_id}]: {text}")
    } else {
        String::new()
    };
    let _ = app
        .agent_runtime
        .dispatch_integration_event(&matched, "message", &conv_keys, &delivery_id, &formatted)
        .await?;

    Ok(Json(serde_json::json!({
        "type": 4,
        "data": {"content": "Acknowledged", "allowed_mentions": {"parse": []}}
    })))
}

pub(super) async fn github_events_webhook(
    State(app): State<Application>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> ApiResult<Json<serde_json::Value>> {
    let connected = load_connected_integrations(&app, IntegrationKind::GithubPr).await?;
    let mut matched = authenticate_provider(
        &app,
        connected,
        &["webhook_secret", "signing_secret"],
        "GITHUB_WEBHOOK_SECRET",
        true,
        |key| verify_github_hmac(&headers, &raw_body, key),
    )
    .await?;
    let body: serde_json::Value = serde_json::from_slice(&raw_body)
        .map_err(|e| DomainError::validation(format!("invalid JSON body: {e}")))?;
    matched.retain(|i| {
        matches_configured_id(
            &i.settings,
            "installation_id",
            body.pointer("/installation/id"),
        ) && matches_configured_id(&i.settings, "repository_id", body.pointer("/repository/id"))
    });
    let gh_event = headers
        .get("x-github-event")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("unknown");
    let delivery_id = headers
        .get("x-github-delivery")
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("gh:{}", hex::encode(&Sha256::digest(&raw_body)[..8])));

    let mapped_kind = match gh_event {
        "issue_comment" => "discussion_comment",
        "pull_request_review_comment" => "review_comment",
        "push" | "pull_request" => "commit",
        other => other,
    };

    let repo = body
        .pointer("/repository/full_name")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let pr_number = body
        .pointer("/pull_request/number")
        .or_else(|| body.pointer("/issue/number"))
        .and_then(serde_json::Value::as_i64);
    let mut conv_keys = Vec::new();
    if !repo.is_empty() {
        conv_keys.push(repo.to_owned());
        if let Some(num) = pr_number {
            conv_keys.push(format!("{repo}#{num}"));
            conv_keys.push(format!("{repo}/pull/{num}"));
        }
    }

    if let Some(id) = body.pointer("/repository/id").and_then(Value::as_u64) {
        conv_keys.push(id.to_string());
        if let Some(number) = pr_number {
            conv_keys.push(format!("{id}#{number}"));
        }
    }
    let comment_body = body
        .pointer("/comment/body")
        .or_else(|| body.pointer("/pull_request/title"))
        .or_else(|| body.pointer("/head_commit/message"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let sender = body
        .pointer("/sender/login")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("github");
    let text = if !comment_body.is_empty() {
        format!("[GitHub {gh_event} on {repo} by {sender}]: {comment_body}")
    } else if !repo.is_empty() {
        format!("[GitHub {gh_event} on {repo} by {sender}]")
    } else {
        String::new()
    };

    let dispatched = app
        .agent_runtime
        .dispatch_integration_event(&matched, mapped_kind, &conv_keys, &delivery_id, &text)
        .await?;

    Ok(Json(serde_json::json!({
        "ok": true,
        "event": gh_event,
        "delivery_id": delivery_id,
        "dispatched": dispatched,
    })))
}

fn matches_configured_id(settings: &Value, key: &str, received: Option<&Value>) -> bool {
    fn identifier(id: &Value) -> Option<String> {
        match id {
            Value::String(s) if !s.trim().is_empty() => Some(s.clone()),
            Value::Number(n) => n.as_u64().map(|n| n.to_string()),
            _ => None,
        }
    }
    settings.get(key).is_none_or(|expected| {
        identifier(expected).is_some_and(|s| received.and_then(identifier) == Some(s))
    })
}

fn matches_slack_team(itg: &Integration, body: &Value) -> bool {
    let team = body.get("team_id").or_else(|| body.pointer("/team/id"));
    matches_configured_id(&itg.settings, "team_id", team)
        && matches_configured_id(&itg.settings, "provider_tenant_id", team)
}
