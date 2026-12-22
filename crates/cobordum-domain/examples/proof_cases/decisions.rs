//! Cross-check the decision and scheduler classifications used in actual runs.
use super::row;
use chrono::{DateTime, Duration, Utc};
use cobordum_domain::{
    cron::{CronTrigger, CronTriggerTarget},
    open_factory::evaluate_gate_predicate,
    public_id::{IdKind, PublicId},
};
use std::collections::BTreeMap;

pub(super) fn cases() {
    gate_outputs();
    for (form, predicate) in [
        "human review required",
        "approval == 'reject'",
        "approval != reject",
        "approval == 'reject' && approval == 'reject'",
        "approval != 'reject' && approval != 'reject'",
        "approval == 'reject",
        "approval !== reject",
        "approval == 'reject' trailing",
        "approval != 'reject' || approval == 'other'",
    ]
    .into_iter()
    .enumerate()
    {
        for (index, answer) in [None, Some(" REJECT "), Some("accept")]
            .into_iter()
            .enumerate()
        {
            let answers = answer
                .map(|value| BTreeMap::from([("approval".to_string(), value.to_string())]))
                .unwrap_or_default();
            let result = match evaluate_gate_predicate(predicate, &answers) {
                Err(_) => "InvalidPredicate",
                Ok(None) => "Prose",
                Ok(Some(true)) => "Matched",
                Ok(Some(false)) => "Excluded",
            };
            row(
                10,
                "gate_predicates",
                format!("(= (decision {form} {index}) {result})"),
            );
        }
    }

    // One-minute period. 0 denotes absent, 1..6 denote minutes past an epoch.
    let epoch = DateTime::<Utc>::UNIX_EPOCH + Duration::days(20000);
    let at = |minute: i64| (minute != 0).then_some(epoch + Duration::minutes(minute));
    let now = epoch + Duration::minutes(4);
    let mut definition = CronTrigger {
        id: PublicId::new(IdKind::CronTrigger),
        org_id: PublicId::new(IdKind::Organization),
        project_id: PublicId::new(IdKind::Project),
        name: String::from("sample"),
        target: CronTriggerTarget::Agent {
            agent_id: PublicId::new(IdKind::Agent),
            delivery_mode: String::from("queued"),
        },
        schedule: String::from("* * * * *"),
        timezone: String::from("UTC"),
        message_template: String::from("Tick"),
        enabled: false,
        next_fire_at: None,
        last_fired_at: None,
        failure_report: Some(serde_json::json!({"message":"previous failure"})),
        created_at: epoch,
        updated_at: epoch,
    };
    reminders(now);
    for enabled in [false, true] {
        definition.enabled = enabled;
        for due in 0..=6 {
            definition.next_fire_at = at(due);
            for requested in 0..=6 {
                let mut copy = definition.clone();
                let ok = copy.record_firing(now, at(requested)).is_ok();
                let next = copy.next_fire_at.map_or(0, |t| (t - epoch).num_minutes());
                let changed = copy.last_fired_at == Some(now)
                    && copy.updated_at == now
                    && copy.failure_report.is_none();
                let unchanged = copy == definition;
                row(
                    10,
                    "cron_firing",
                    format!(
                        "(= (firing {enabled} {due} {requested} 4 5) (Post {ok} {} {next} {changed} {unchanged}))",
                        copy.enabled
                    ),
                );
            }
        }
    }
}

fn reminders(now: DateTime<Utc>) {
    use cobordum_domain::cron::Reminder;
    use serde_json::json;
    // The limit here is independent of the production constant.
    let year = 365 * 86_400;
    let absolute = [
        None,
        Some(now),
        Some(now + Duration::seconds(1)),
        Some(now + Duration::seconds(year)),
        Some(now + Duration::seconds(year + 1)),
    ];
    let relative = [
        None,
        Some(-1),
        Some(0),
        Some(1),
        Some(year),
        Some(year + 1),
        Some(i64::MAX),
    ];
    for cron in [false, true] {
        for zone in [false, true] {
            for (a, at) in absolute.into_iter().enumerate() {
                for (d, delay) in relative.into_iter().enumerate() {
                    let mut args = json!({"message":"Reminder"});
                    if cron {
                        args["cron"] = json!("0 9 * * 1-5");
                    }
                    if zone {
                        args["timezone"] = json!("UTC");
                    }
                    if let Some(value) = at {
                        args["timestamp"] = json!(value);
                    }
                    if let Some(value) = delay {
                        args["delay_seconds"] = json!(value);
                    }
                    let kind = match Reminder::parse(&args, now, "demo") {
                        Ok(Reminder::Once { .. }) => 1,
                        Ok(Reminder::Recurring { .. }) => 2,
                        Err(_) => 0,
                    };
                    row(
                        10,
                        "reminders",
                        format!("(= (reminder {cron} {zone} {a} {d}) {kind})"),
                    );
                }
            }
        }
    }
}

fn gate_outputs() {
    use cobordum_domain::interaction::{InteractionOption, InteractionQuestion};
    use cobordum_domain::open_factory::GateOutputs;
    let labels = ["Yes", "NO", "Revise", "wait"];
    for n in 1..=labels.len() {
        let declaration = labels[..n].join(" | ");
        let Ok(current) = GateOutputs::parse(&declaration) else {
            continue;
        };
        for legacy in [false, true] {
            let mut options = current.options();
            if legacy && n > 1 {
                options.push(InteractionOption {
                    label: "Other".to_owned(),
                    allows_text: true,
                });
            }
            let question = InteractionQuestion {
                prompt: "Continue?".to_owned(),
                multiple: false,
                options,
            };
            let Ok(saved) = GateOutputs::from_question(&question) else {
                continue;
            };
            let count = question.options.len();
            let text = question.options.last().is_some_and(|o| o.allows_text);
            for (answer, raw) in ["  ", "yES", " no ", "REVISE", "Wait", "Free text"]
                .into_iter()
                .enumerate()
            {
                let restored = saved.select(raw).map_err(|e| e.code);
                assert_eq!(restored, current.select(raw).map_err(|e| e.code));
                let result = match restored {
                    Err(code) => {
                        assert_eq!(code, cobordum_domain::error::ErrorCode::ValidationFailed);
                        "Refused".to_owned()
                    }
                    Ok(a) if a.free_text => {
                        assert_eq!(a.value, raw.trim());
                        format!("(Free {})", a.option_index)
                    }
                    Ok(a) => {
                        assert_eq!(labels.get(a.option_index), Some(&a.value));
                        format!("(Fixed {})", a.option_index)
                    }
                };
                row(
                    15,
                    "gate_outputs",
                    format!("(= (render {n} {answer} {legacy}) (Display {count} {text} {result}))"),
                );
            }
        }
    }
}
