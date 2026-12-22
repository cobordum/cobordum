//! Authenticate provider callbacks before selecting a tenant, authorizing a
//! permission decision or admitting untrusted input.
use super::*;
use cobordum_domain::interaction::AgentInteractionKind;
use serde_json::Value;

/// The parts of a callback that can be rejected without any stored key.
/// Parse them before reading integrations or decrypting a credential.
struct Signed<'a> {
    signature: Vec<u8>,
    timestamp: &'a str,
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

fn fresh_timestamp<'a>(headers: &'a HeaderMap, name: &str, now: i64) -> DomainResult<&'a str> {
    let raw = header(headers, name)
        .ok_or_else(|| DomainError::unauthorized(format!("missing {name}")))?;
    let sent: i64 = raw
        .parse()
        .map_err(|_| DomainError::unauthorized(format!("invalid {name}")))?;
    if now.abs_diff(sent) > 300 {
        return Err(DomainError::unauthorized(
            "webhook timestamp skew exceeded 5 minutes",
        ));
    }
    Ok(raw)
}

fn signature<const N: usize>(
    headers: &HeaderMap,
    name: &str,
    prefix: &str,
) -> DomainResult<Vec<u8>> {
    header(headers, name)
        .and_then(|s| s.trim().strip_prefix(prefix))
        .and_then(|s| hex::decode(s).ok())
        .filter(|bytes| bytes.len() == N)
        .ok_or_else(|| DomainError::unauthorized(format!("missing or malformed {name}")))
}

impl<'a> Signed<'a> {
    fn slack(headers: &'a HeaderMap, now: i64) -> DomainResult<Self> {
        Ok(Self {
            timestamp: fresh_timestamp(headers, "x-slack-request-timestamp", now)?,
            signature: signature::<32>(headers, "x-slack-signature", "v0=")?,
        })
    }

    fn github(headers: &'a HeaderMap) -> DomainResult<Self> {
        Ok(Self {
            timestamp: "",
            signature: signature::<32>(headers, "x-hub-signature-256", "sha256=")?,
        })
    }

    fn discord(headers: &'a HeaderMap, now: i64) -> DomainResult<Self> {
        Ok(Self {
            timestamp: fresh_timestamp(headers, "x-signature-timestamp", now)?,
            signature: signature::<64>(headers, "x-signature-ed25519", "")?,
        })
    }

    fn verify_hmac(&self, signed: &[&[u8]], secret: &str) -> bool {
        let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_bytes()) else {
            return false;
        };
        for part in signed {
            mac.update(part);
        }
        mac.finalize()
            .into_bytes()
            .as_slice()
            .ct_eq(&self.signature)
            .into()
    }

    fn verify_ed25519(&self, body: &[u8], public_key: &str) -> bool {
        let key = hex::decode(public_key.trim())
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            .and_then(|b| ed25519_dalek::VerifyingKey::from_bytes(&b).ok());
        let signature = ed25519_dalek::Signature::from_slice(&self.signature);
        let message = [self.timestamp.as_bytes(), body].concat();
        matches!((key, signature), (Some(k), Ok(s)) if k.verify_strict(&message, &s).is_ok())
    }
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

/// A message outside a thread is the first of its own thread.
fn slack_action_thread(body: &Value) -> Option<&str> {
    body.pointer("/message/thread_ts")
        .or_else(|| body.pointer("/container/thread_ts"))
        .or_else(|| body.pointer("/message/ts"))
        .and_then(Value::as_str)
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
                slack_action_thread(body).is_some_and(|ts| format!("{channel}:{ts}") == key)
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

/// How to authenticate one provider's callbacks.
struct Provider<'a> {
    name: &'a str,
    /// Integration fields that hold a dedicated key.
    fields: &'a [&'a str],
    /// Environment variable with the installation's shared key.
    env_key: &'a str,
    /// Accept unsigned callbacks if the installation allows insecure defaults.
    unsigned_dev: bool,
}

/// Return the integrations that both match the callback and verify its
/// signature. A shared key authorizes only integrations without a dedicated
/// key. An unavailable credential must not enable an unsigned fallback.
///
/// The identifiers behind `relevant` are not authenticated yet. They only
/// select which keys to try first. A callback signed by any other installed
/// integration is still acknowledged, because providers disable endpoints
/// that keep rejecting their events. Limit that scan, since each attempt can
/// decrypt a credential for every integration of every tenant.
async fn authenticate_provider(
    app: &Application,
    connected: Vec<Integration>,
    provider: &Provider<'_>,
    relevant: impl Fn(&Integration) -> bool,
    verify: impl Fn(&str) -> bool,
) -> DomainResult<Vec<Integration>> {
    let verified = async |itg: &Integration| {
        resolve_integration_secret_field(app, itg, provider.fields)
            .await
            .is_some_and(|key| verify(&key))
    };
    let (dedicated, shared): (Vec<_>, Vec<_>) = connected
        .into_iter()
        .partition(|itg| has_per_integration_secret(itg, provider.fields));
    let has_dedicated = !dedicated.is_empty();
    let (candidates, others): (Vec<_>, Vec<_>) = dedicated.into_iter().partition(&relevant);
    let mut matched = Vec::new();
    for itg in candidates {
        if verified(&itg).await {
            matched.push(itg);
        }
    }
    let shared = shared.into_iter().filter(&relevant);
    let global = std::env::var(provider.env_key)
        .ok()
        .filter(|v| !v.trim().is_empty());
    match &global {
        Some(key) if verify(key) => {
            matched.extend(shared);
            return Ok(matched);
        }
        _ if !matched.is_empty() => return Ok(matched),
        None if !has_dedicated
            && provider.unsigned_dev
            && app.deps.config.allow_insecure_dev_defaults =>
        {
            return Ok(shared.collect());
        }
        _ => {}
    }
    if !others.is_empty() {
        let bucket = format!("webhook:scan:{}", provider.name);
        limit_attempts(app, &bucket, 60, "too many unrecognized webhook callbacks").await?;
        for itg in others {
            if verified(&itg).await {
                return Ok(matched);
            }
        }
    }
    Err(DomainError::unauthorized("no matching provider signature"))
}

/// Without a usable signature only the insecure development path can still
/// accept the callback.
fn require_signed<'a>(
    app: &Application,
    provider: &Provider<'_>,
    signed: DomainResult<Signed<'a>>,
) -> DomainResult<Option<Signed<'a>>> {
    match signed {
        Ok(signed) => Ok(Some(signed)),
        Err(_) if provider.unsigned_dev && app.deps.config.allow_insecure_dev_defaults => Ok(None),
        Err(err) => Err(err),
    }
}

async fn authenticate_slack_webhook(
    app: &Application,
    headers: &HeaderMap,
    raw_body: &[u8],
    body: &Value,
    unsigned_dev: bool,
) -> DomainResult<Vec<Integration>> {
    let provider = Provider {
        name: "slack",
        fields: &["signing_secret"],
        env_key: "SLACK_SIGNING_SECRET",
        unsigned_dev,
    };
    let now = app.deps.clock.now().timestamp();
    let signed = require_signed(app, &provider, Signed::slack(headers, now))?;
    let integrations = load_connected_integrations(app, IntegrationKind::SlackThread).await?;
    authenticate_provider(
        app,
        integrations,
        &provider,
        |itg| matches_slack_team(itg, body),
        |secret| {
            signed.as_ref().is_some_and(|s| {
                let prefix = format!("v0:{}:", s.timestamp);
                s.verify_hmac(&[prefix.as_bytes(), raw_body], secret)
            })
        },
    )
    .await
}

/// Parse a body for routing before it is authenticated. Report a malformed
/// one only to a caller with a valid signature.
fn json_body(raw: &[u8]) -> DomainResult<Value> {
    serde_json::from_slice(raw)
        .map_err(|e| DomainError::validation(format!("invalid JSON body: {e}")))
}

fn slack_action_body(headers: &HeaderMap, raw: &Bytes) -> DomainResult<Value> {
    let parsed = parse_json_or_form_body(headers, raw)?;
    match parsed.get("payload").and_then(Value::as_str) {
        Some(payload) => serde_json::from_str(payload)
            .map_err(|e| DomainError::validation(format!("invalid Slack payload JSON: {e}"))),
        None => Ok(parsed),
    }
}

/// Edits, deletions and channel notices repeat or only describe other messages. The app's own
/// posts must not start another turn, or an agent could answer itself.
fn is_new_slack_message(body: &Value, event: &Value, text: &str) -> bool {
    let subtype = event.get("subtype").and_then(Value::as_str);
    let has_content = matches!(
        subtype,
        None | Some("bot_message" | "file_share" | "me_message" | "thread_broadcast")
    );
    let app = body.get("api_app_id").and_then(Value::as_str);
    let author = event
        .get("app_id")
        .or_else(|| event.pointer("/bot_profile/app_id"))
        .and_then(Value::as_str);
    has_content && !text.trim().is_empty() && (app.is_none() || app != author)
}

pub(super) async fn slack_events_webhook(
    State(app): State<Application>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> ApiResult<Json<serde_json::Value>> {
    let body = json_body(&raw_body);
    let routing = body.as_ref().unwrap_or(&Value::Null);
    let matched_integrations =
        authenticate_slack_webhook(&app, &headers, &raw_body, routing, true).await?;
    let body = body?;
    if body.get("type").and_then(serde_json::Value::as_str) == Some("url_verification")
        && let Some(challenge) = body.get("challenge").and_then(serde_json::Value::as_str)
    {
        return Ok(Json(serde_json::json!({"challenge": challenge})));
    }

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
        let is_message = matches!(ev_type, "app_mention" | "message");
        if is_message && !is_new_slack_message(&body, ev, text) {
            return Ok(Json(serde_json::json!({"ok": true, "dispatched": 0})));
        }
        // Slack sends `app_mention` and `message` with different event IDs for one mention, so a
        // message is identified by its own `ts` (NEVER `thread_ts`). Otherwise prefer `event_id`,
        // then the SHA-256 of the raw body.
        let message_id = msg_ts.map(|ts| format!("slack:{channel}:{ts}"));
        let provider_id = body
            .get("event_id")
            .or_else(|| ev.get("event_id"))
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned);
        let event_id = if is_message {
            message_id.or(provider_id)
        } else {
            provider_id.or(message_id)
        }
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
    let body = slack_action_body(&headers, &raw_body);
    let routing = body.as_ref().unwrap_or(&Value::Null);
    let matched_integrations =
        authenticate_slack_webhook(&app, &headers, &raw_body, routing, false).await?;
    let body = body?;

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
    let mut conv_keys = Vec::new();
    if !channel.is_empty() {
        conv_keys.push(channel.to_owned());
        conv_keys.extend(slack_action_thread(&body).map(|ts| format!("{channel}:{ts}")));
    }
    let choice = if action_value.is_empty() {
        slack_choice(body.pointer("/actions/0"))
    } else {
        action_value.to_owned()
    };
    let text = if !choice.is_empty() {
        format!("[Slack action {action_id}]: {choice}")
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
    let provider = Provider {
        name: "discord",
        fields: &["public_key", "discord_public_key"],
        env_key: "DISCORD_PUBLIC_KEY",
        unsigned_dev: false,
    };
    let signed = Signed::discord(&headers, app.deps.clock.now().timestamp())?;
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
        &provider,
        |_| true,
        |key| signed.verify_ed25519(&raw_body, key),
    )
    .await?;
    let body = json_body(&raw_body)?;
    if body["application_id"].as_str() != Some(&app_id) {
        return Err(DomainError::unauthorized("Discord application mismatch").into());
    }
    if body.get("type").and_then(serde_json::Value::as_u64) == Some(1) {
        return Ok(Json(serde_json::json!({"type": 1})));
    }
    // Discord completes an option while the user is still typing.
    if body["type"] == 4 {
        let none = serde_json::json!({"type": 8, "data": {"choices": []}});
        return Ok(Json(none));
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
    let text = discord_text(&body);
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

/// Menus and pickers have no `value`. Their choice is in a field such as
/// `selected_option`, `selected_users` or `selected_date`.
fn slack_choice(action: Option<&Value>) -> String {
    let selected = action
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter(|(name, _)| name.starts_with("selected_"));
    let mut chosen = Vec::new();
    for (_, value) in selected {
        let items = value
            .as_array()
            .map_or(std::slice::from_ref(value), Vec::as_slice);
        chosen.extend(
            items
                .iter()
                .filter_map(|v| plain(v.get("value").unwrap_or(v))),
        );
    }
    chosen.join(", ")
}

fn plain(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(_) | Value::Bool(_) => Some(value.to_string()),
        _ => None,
    }
}

/// `deploy env=prod` for a command, `ask question text=why?` for a subcommand, and
/// the ID with the chosen values for a button, a menu or a form.
fn discord_text(body: &Value) -> String {
    fn collect(item: &Value, words: &mut Vec<String>) {
        let name = item["name"].as_str().or_else(|| item["custom_id"].as_str());
        let values: Vec<_> = match &item["values"] {
            Value::Array(values) => values.iter().filter_map(plain).collect(),
            _ => plain(&item["value"]).into_iter().collect(),
        };
        match (name, values.join(",")) {
            (Some(name), values) if !values.is_empty() => words.push(format!("{name}={values}")),
            (Some(name), _) => words.push(name.to_owned()),
            (None, _) => {}
        }
        for key in ["options", "components"] {
            for child in item[key].as_array().into_iter().flatten() {
                collect(child, words);
            }
        }
        if item["component"].is_object() {
            collect(&item["component"], words);
        }
    }
    let mut words = Vec::new();
    let data = &body["data"];
    collect(data, &mut words);
    // A command from the menu of a message or a user has no options.
    if let Some(target) = data["target_id"].as_str() {
        match data["resolved"]["messages"][target]["content"].as_str() {
            Some(content) => words.push(format!("message={target}: {content}")),
            None if data["type"] == 3 => words.push(format!("message={target}")),
            None => words.push(format!("user={target}")),
        }
    }
    if words.is_empty() {
        let content = body
            .pointer("/data/content")
            .or_else(|| body.pointer("/message/content"));
        return content.and_then(Value::as_str).unwrap_or("").to_owned();
    }
    words.join(" ")
}

/// Edits, deletions and labels repeat or only describe earlier content. Forgejo writes
/// `synchronized`.
fn is_new_github_content(event: &str, body: &Value) -> bool {
    let action = body.get("action").and_then(Value::as_str);
    match event {
        "issue_comment" | "pull_request_review_comment" => action == Some("created"),
        "pull_request" => matches!(
            action,
            Some("opened" | "reopened" | "synchronize" | "synchronized" | "ready_for_review")
        ),
        "push" => body.get("deleted") != Some(&Value::Bool(true)),
        _ => true,
    }
}

/// An agent must not answer the comments of its own app.
async fn without_own_github_app(
    app: &Application,
    integrations: Vec<Integration>,
    body: &Value,
) -> Vec<Integration> {
    // Only issue comments name the app. Review comments have just its login.
    let bot = body
        .pointer("/comment/user/login")
        .and_then(Value::as_str)
        .and_then(|login| login.strip_suffix("[bot]"));
    let integrations: Vec<_> = integrations
        .into_iter()
        .filter(|itg| bot.is_none() || itg.settings["app_slug"].as_str() != bot)
        .collect();
    let Some(author) = body
        .pointer("/comment/performed_via_github_app/id")
        .and_then(Value::as_u64)
        .map(|id| id.to_string())
    else {
        return integrations;
    };
    let mut others = Vec::new();
    for itg in integrations {
        let configured = matches!(&itg.settings["app_id"], Value::String(id) if *id == author)
            || itg.settings["app_id"].as_u64().map(|id| id.to_string()) == Some(author.clone());
        let own = configured
            || resolve_integration_secret_field(app, &itg, &["app_id"])
                .await
                .as_ref()
                == Some(&author);
        if !own {
            others.push(itg);
        }
    }
    others
}

pub(super) async fn github_events_webhook(
    State(app): State<Application>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> ApiResult<Json<serde_json::Value>> {
    let provider = Provider {
        name: "github",
        fields: &["webhook_secret", "signing_secret"],
        env_key: "GITHUB_WEBHOOK_SECRET",
        unsigned_dev: true,
    };
    let signed = require_signed(&app, &provider, Signed::github(&headers))?;
    let body = json_body(&raw_body);
    let routing = body.as_ref().unwrap_or(&Value::Null);
    let connected = load_connected_integrations(&app, IntegrationKind::GithubPr).await?;
    let matched = authenticate_provider(
        &app,
        connected,
        &provider,
        |itg| matches_github_source(itg, routing),
        |key| {
            signed
                .as_ref()
                .is_some_and(|s| s.verify_hmac(&[&raw_body], key))
        },
    )
    .await?;
    let body = body?;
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

    let matched = if is_new_github_content(gh_event, &body) {
        without_own_github_app(&app, matched, &body).await
    } else {
        Vec::new()
    };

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

fn matches_github_source(itg: &Integration, body: &Value) -> bool {
    [
        ("installation_id", "/installation/id"),
        ("repository_id", "/repository/id"),
    ]
    .iter()
    .all(|(key, pointer)| matches_configured_id(&itg.settings, key, body.pointer(pointer)))
}

fn matches_slack_team(itg: &Integration, body: &Value) -> bool {
    let team = body.get("team_id").or_else(|| body.pointer("/team/id"));
    matches_configured_id(&itg.settings, "team_id", team)
        && matches_configured_id(&itg.settings, "provider_tenant_id", team)
}
