//! Evaluate the real domain functions. The Python runner checks the printed
//! ground equalities against definitions extracted from the project's SMT files.
#[path = "proof_cases/compaction.rs"]
mod compaction;
#[path = "proof_cases/decisions.rs"]
mod decisions;
#[path = "proof_cases/execution.rs"]
mod execution;
#[path = "proof_cases/governance.rs"]
mod governance;
#[path = "proof_cases/model_history.rs"]
mod model_history;
#[path = "proof_cases/resume_entry.rs"]
mod resume_entry;
#[path = "proof_cases/timeline.rs"]
mod timeline;
#[path = "proof_cases/webhooks.rs"]
mod webhooks;
#[path = "proof_cases/worker_openings.rs"]
mod worker_openings;
#[path = "proof_cases/workflows.rs"]
mod workflows;

use cobordum_domain::{
    error::ErrorCode,
    eval::{
        AssertionOutcome, EvalAssertion, EvalCaseResult, ObservedAgentBehavior,
        aggregate_case_score, aggregate_suite_score,
    },
    execution::{ToolCallCaller, ToolCallState},
    factory_checkpoint::{GateChange, WorkerWait, valid_run_transition},
    learning::{RecursiveLearningPolicy, decide_generation_promotion},
    model_limits::RequestBudget,
    open_factory::{
        CompiledGate, GateEvaluationStatus, check_blueprint_transition_budget,
        evaluate_blueprint_gate_pause,
    },
    permission::{ToolPermission, ToolPermissionMode},
    public_id::{IdKind, PublicId},
    rbac::{
        Action, AuthContext, OrgRole, PrincipalKind, ProjectRole, action_implies, org_role_grants,
        project_role_grants,
    },
    sandbox_contract::{SandboxIsolationMode, TaintLevel},
    swarm::{SpawnQuotaInput, check_spawn_quota, merge_sandbox_mode},
};

fn row(proof: u8, group: &str, expression: String) {
    println!("COMPARE\t{proof:02}\t{group}\t{expression}");
}

fn main() {
    execution::cases();
    compaction::cases();
    decisions::cases();
    governance::cases();
    model_history::cases();
    resume_entry::cases();
    timeline::cases();
    webhooks::cases();
    worker_openings::cases();
    workflows::cases();
    budget_cases();
    use Action::*;
    let actions = [
        OrgOwn,
        OrgManage,
        OrgRead,
        OrgSecretsManage,
        OrgSecretsList,
        ProjectAccessManage,
        ProjectManage,
        ProjectRead,
        ProjectSecretsManage,
        ProjectSecretsList,
        AgentOperate,
        AgentRead,
        MachineManage,
        MachineRead,
    ];
    for target in actions {
        for grant in actions {
            let actual = action_implies(grant, target);
            row(
                3,
                "actions",
                format!("(= (action_implies Act{grant:?} Act{target:?}) {actual})"),
            );
        }
        for r in [OrgRole::Owner, OrgRole::Admin, OrgRole::Member] {
            let actual = org_role_grants(r, target);
            row(
                3,
                "org_roles",
                format!("(= (org_role_grants Org{r:?} Act{target:?}) {actual})"),
            );
        }
        for r in [
            ProjectRole::Admin,
            ProjectRole::Developer,
            ProjectRole::Operator,
            ProjectRole::Viewer,
        ] {
            let actual = project_role_grants(r, target);
            row(
                3,
                "project_roles",
                format!("(= (project_role_grants Proj{r:?} Act{target:?}) {actual})"),
            );
        }
    }

    let org = PublicId::new(IdKind::Organization);
    let project = PublicId::new(IdKind::Project);
    for kind in [
        PrincipalKind::User,
        PrincipalKind::OrgApiKey,
        PrincipalKind::MachineDaemon,
    ] {
        for role in [
            None,
            Some(OrgRole::Owner),
            Some(OrgRole::Admin),
            Some(OrgRole::Member),
        ] {
            for assigned in [
                None,
                Some(ProjectRole::Admin),
                Some(ProjectRole::Developer),
                Some(ProjectRole::Operator),
                Some(ProjectRole::Viewer),
            ] {
                let ctx = AuthContext {
                    principal_kind: kind,
                    principal_id: PublicId::new(IdKind::User),
                    has_browser_session: false,
                    org_roles: role.map(|r| (org, r)).into_iter().collect(),
                    project_roles: assigned.map(|r| ((org, project), r)).into_iter().collect(),
                };
                let r = role.unwrap_or(OrgRole::Member);
                let pr = assigned.unwrap_or(ProjectRole::Viewer);
                for action in actions {
                    let is_member =
                        format!("(effective_member Pk{kind:?} {} Org{r:?})", role.is_some());
                    let can_org = ctx.can_org(org, action);
                    let can_project = ctx.can_project(org, project, action);
                    row(
                        3,
                        "authorization",
                        format!(
                            "(and (= (and {is_member} (org_role_grants Org{r:?} Act{action:?})) {can_org}) (= (and {is_member} (grant_project Org{r:?} {} Proj{pr:?} Act{action:?})) {can_project}))",
                            assigned.is_some()
                        ),
                    );
                }
            }
        }
    }

    for mode in [
        ToolPermissionMode::AlwaysAllow,
        ToolPermissionMode::AlwaysAsk,
        ToolPermissionMode::AlwaysDeny,
    ] {
        let p = ToolPermission {
            mode,
            ..ToolPermission::default()
        };
        for caller in [ToolCallCaller::Model, ToolCallCaller::Program] {
            for allowed in [false, true] {
                for approval in [false, true] {
                    let state = match mode.initial_state(caller, allowed, approval) {
                        ToolCallState::Ready => "TsReady",
                        ToolCallState::AwaitingPermission => "TsAwaitingApproval",
                        ToolCallState::Completed => "TsDenied",
                        other => panic!("unexpected initial state {other:?}"),
                    };
                    row(
                        4,
                        "runtime_permission",
                        format!(
                            "(permission_step (effective_policy (ite {allowed} AlwaysAllow AlwaysDeny) (ite {approval} AlwaysAsk AlwaysAllow) {mode:?}) Caller{caller:?} 1 Absent TsCreated {state})"
                        ),
                    );
                }
            }
            // Compare only the initial transition, with no supplied interaction.
            let state = match p.evaluate_transition(caller) {
                ToolCallState::Ready => "TsReady",
                ToolCallState::AwaitingPermission => "TsAwaitingApproval",
                ToolCallState::Completed => "TsDenied",
                other => panic!("unexpected initial state {other:?}"),
            };
            row(
                4,
                "initial_permission",
                format!("(permission_step {mode:?} Caller{caller:?} 1 Absent TsCreated {state})"),
            );
        }
    }

    // Fix require_eval_gate=true as required by the Rust validator. Use every
    // representable minimum delta to identify inputs outside the proof domain.
    for delta in 0..=u8::MAX {
        let policy = RecursiveLearningPolicy {
            min_improvement_delta_pct: delta,
            ..RecursiveLearningPolicy::default()
        };
        let valid = policy.validate().is_ok();
        row(
            7,
            "learning_delta",
            format!(
                "(= (valid_learning_policy {} {delta} {}) {valid})",
                policy.max_recursion_depth, policy.target_score_pct
            ),
        );
    }
    for target in [0, 65, 100] {
        for delta in [0, 1, 5, 100] {
            let p = RecursiveLearningPolicy {
                target_score_pct: target,
                min_improvement_delta_pct: delta,
                ..RecursiveLearningPolicy::default()
            };
            for a in [0, 1, 60, 64, 65, 99, 100] {
                for b in [0, 1, 60, 64, 65, 99, 100] {
                    for errors in [0, 1] {
                        let outcome = decide_generation_promotion(&p, a, b, errors);
                        row(
                            7,
                            "promotion",
                            format!(
                                "(= (decide_generation_promotion {target} {delta} {a} {b} {errors}) Go{outcome:?})"
                            ),
                        );
                    }
                }
            }
        }
    }

    let levels = [
        TaintLevel::Trusted,
        TaintLevel::Internal,
        TaintLevel::Untrusted,
    ];
    for a in levels {
        for b in levels {
            row(
                8,
                "taint",
                format!(
                    "(= (join_taint Taint{a:?} Taint{b:?}) Taint{:?})",
                    a.join(b)
                ),
            );
        }
    }
    let modes = [
        None,
        Some(SandboxIsolationMode::Direct),
        Some(SandboxIsolationMode::DualSandbox),
    ];
    let sm = |m| match m {
        None => "SmNone",
        Some(SandboxIsolationMode::Direct) => "SmDirect",
        Some(SandboxIsolationMode::DualSandbox) => "SmDualSandbox",
    };
    for a in modes {
        for b in modes {
            row(
                8,
                "sandbox",
                format!(
                    "(= (merge_sandbox_mode {} {}) {})",
                    sm(a),
                    sm(b),
                    sm(merge_sandbox_mode(a, b))
                ),
            );
        }
    }
    // One cross product of boundary classes, including minima, hard limits and u32::MAX.
    for (depth, depth_cap) in [
        (0, 0),
        (0, 1),
        (6, 7),
        (7, 7),
        (7, 8),
        (8, 9),
        (u32::MAX, u32::MAX),
    ] {
        for (total, cap) in [
            (0, 0),
            (0, 1),
            (1, 1),
            (63, 64),
            (63, 65),
            (64, 65),
            (u32::MAX, u32::MAX),
        ] {
            for children in [None, Some(1), Some(2), Some(3)] {
                for instances in [None, Some(0), Some(1), Some(2)] {
                    let quota = SpawnQuotaInput {
                        caller_depth: depth,
                        effective_max_depth: depth_cap,
                        active_children_total: 2,
                        max_subagents: children,
                        active_children_for_key: 1,
                        max_instances_for_key: instances,
                        swarm_total_agents: total,
                        max_swarm_agents: cap,
                    };
                    let actual = check_spawn_quota(&quota).is_ok();
                    row(
                        8,
                        "spawn",
                        format!(
                            "(= (check_spawn_quota (mk-spawn-quota {depth} {depth_cap} 2 {} {} 1 {} {} {total} {cap})) {actual})",
                            children.is_some(),
                            children.unwrap_or(0),
                            instances.is_some(),
                            instances.unwrap_or(0)
                        ),
                    );
                }
            }
        }
    }

    for when in [None, Some("conditional".to_owned())] {
        let gate = CompiledGate {
            name: "g".to_owned(),
            when,
            prompt: "approve".to_owned(),
            outputs: "answer".to_owned(),
            extensions: Default::default(),
        };
        for condition in [false, true] {
            for response in [None, Some(""), Some(" \n\t"), Some("yes")] {
                let actual = match evaluate_blueprint_gate_pause(&gate, condition, response) {
                    GateEvaluationStatus::Skipped => "GateSkipped",
                    GateEvaluationStatus::PausedAwaitingHuman => "GatePaused",
                    GateEvaluationStatus::Satisfied => "GateSatisfied",
                };
                row(
                    9,
                    "gate",
                    format!(
                        "(= (evaluate_gate_pause {} {condition} {} {}) {actual})",
                        gate.when.is_some(),
                        response.is_some(),
                        response.is_some_and(|s| !s.trim().is_empty())
                    ),
                );
            }
        }
    }
    for cap in [
        None,
        Some(0),
        Some(1),
        Some(31),
        Some(32),
        Some(127),
        Some(128),
        Some(129),
        Some(u32::MAX),
    ] {
        for n in (0..=130).chain([u32::MAX]) {
            let actual = check_blueprint_transition_budget(n, cap);
            if let Ok(next) = actual {
                assert_eq!(n.checked_add(1), Some(next));
                assert!(next <= 128);
            }
            row(
                9,
                "transitions",
                format!(
                    "(= (check_transition_budget {n} {} {}) {})",
                    cap.is_some(),
                    cap.unwrap_or(0),
                    actual.is_ok()
                ),
            );
            let outcome = match actual {
                Ok(next) => next.to_string(),
                Err(e) if e.code == ErrorCode::ContractViolation => "(- 1)".to_owned(),
                Err(e) if e.code == ErrorCode::ValidationFailed => "(- 2)".to_owned(),
                // Zero cannot be a next edge or either expected error.
                Err(_) => "0".to_owned(),
            };
            row(
                18,
                "transition_outcome",
                format!(
                    "(= (next-edge {n} {} {}) {outcome})",
                    cap.is_some(),
                    cap.unwrap_or(0),
                ),
            );
        }
    }

    use cobordum_domain::events::MAX_AGENT_SEQUENCE;
    let bounds = [
        0,
        1,
        2,
        7,
        8,
        9,
        10,
        MAX_AGENT_SEQUENCE - 8,
        MAX_AGENT_SEQUENCE - 7,
        MAX_AGENT_SEQUENCE - 1,
        MAX_AGENT_SEQUENCE,
        MAX_AGENT_SEQUENCE + 1,
        i64::MAX - 8,
        i64::MAX - 7,
        i64::MAX - 1,
        i64::MAX,
    ];
    for sequence in bounds {
        for last in bounds {
            let pause = WorkerWait {
                agent_id: PublicId::new(IdKind::Agent),
                config_id: PublicId::new(IdKind::AgentConfig),
                control_id: PublicId::new(IdKind::AgentInteraction),
                turn_id: PublicId::new(IdKind::AgentTurn),
                sequence,
            };
            let range = pause.continuation_range(last);
            if let Some(window) = &range {
                assert_eq!(*window.start(), sequence + 1);
                assert_eq!(*window.end(), last);
            }
            row(
                10,
                "worker_range",
                format!("(= (worker-range {sequence} {last}) {})", range.is_some()),
            );
        }
    }

    let states = [
        ("running", "Running"),
        ("paused_on_gate", "Gate"),
        ("paused_on_tool_approval", "ToolApproval"),
        ("completed", "Done"),
        ("failed", "Failed"),
        ("unknown", "Invalid"),
    ];
    for (from, prior) in states.into_iter().chain([("", "Absent")]) {
        for (to, next) in states {
            for (write, label) in [
                (GateChange::Open, "OpenGate"),
                (GateChange::Unchanged, "NoGate"),
                (GateChange::Resolve, "ResolveGate"),
                (GateChange::Cancel, "CancelGate"),
                (GateChange::ResumeWorker, "ResumeWorker"),
            ] {
                for (n, m) in [
                    (0, 0),
                    (0, 1),
                    (1, 0),
                    (1, 1),
                    (1, 2),
                    (1, 3),
                    (u64::MAX - 1, u64::MAX),
                    (u64::MAX, 0),
                ] {
                    let valid = valid_run_transition(
                        (!from.is_empty()).then_some((from, n)),
                        (to, m),
                        write,
                    );
                    row(
                        10,
                        "checkpoints",
                        format!("(= (advance {prior} {n} {next} {m} {label}) {valid})"),
                    );
                }
            }
        }
    }
    for w in [
        0,
        2,
        4095,
        4096,
        20479,
        20480,
        163839,
        163840,
        i32::MAX as u32,
    ] {
        for limit in [0, 1, 100, u32::MAX] {
            for used in [0, 1, 99, 100, u64::MAX] {
                for output in [0, 1, 1024, i32::MAX as u32] {
                    let budget = RequestBudget::new(
                        (w != 0).then_some(w),
                        (limit != 0).then_some(limit),
                        used,
                        (output != 0).then_some(output),
                    );
                    for input in [0, 1, 99, 100, 3071, 3072, u64::MAX] {
                        let outcome = match budget.as_ref().ok().and_then(|b| b.fit(input).ok()) {
                            Some(Some(tokens)) => tokens.to_string(),
                            Some(None) => "(- 1)".to_owned(),
                            None => "(- 2)".to_owned(),
                        };
                        row(
                            10,
                            "token_budget",
                            format!("(= (fit {w} {limit} {used} {output} {input}) {outcome})"),
                        );
                    }
                }
            }
        }
    }

    // Enumerate all assertion truth vectors through length six. Model a
    // separate failed-launch case, including a zero requested pass threshold.
    for count in 0..=6 {
        for mask in 0..(1u32 << count) {
            let assertions: Vec<_> = (0..count)
                .map(|i| AssertionOutcome {
                    passed: mask & (1 << i) != 0,
                    detail: String::new(),
                    assertion: EvalAssertion::MaxTokens {
                        max_total_tokens: 1,
                    },
                })
                .collect();
            let hits = mask.count_ones();
            let (pass, score) = aggregate_case_score(&assertions);
            row(
                10,
                "case_score",
                format!(
                    "(and (= (case-ok {hits} {count}) {pass}) (= (pct {hits} {count}) {score}))"
                ),
            );
            let mut cases: Vec<_> = assertions
                .iter()
                .map(|test| EvalCaseResult {
                    case_id: String::new(),
                    case_name: String::new(),
                    agent_id: None,
                    passed: test.passed,
                    score_pct: if test.passed { 100 } else { 0 },
                    observed: ObservedAgentBehavior::default(),
                    assertion_outcomes: vec![test.clone()],
                    error: None,
                })
                .collect();
            for error in [false, true] {
                if error {
                    cases.push(EvalCaseResult {
                        case_id: String::new(),
                        case_name: String::new(),
                        agent_id: None,
                        passed: false,
                        score_pct: 0,
                        observed: ObservedAgentBehavior::default(),
                        assertion_outcomes: Vec::new(),
                        error: Some("launch failed".to_owned()),
                    });
                }
                let n = cases.len();
                for threshold in [0, 1, 33, 50, 66, 99, 100] {
                    let s = aggregate_suite_score(&cases, threshold);
                    row(
                        10,
                        "suite_score",
                        format!(
                            "(and (= (suite-ok {hits} {n} {error} {threshold}) {}) (= (pct {hits} {n}) {}) (= (pct {hits} {n}) {}))",
                            s.passed, s.pass_rate_pct, s.mean_score_pct
                        ),
                    );
                }
            }
        }
    }
}

fn budget_cases() {
    use chrono::{DateTime, Duration, Utc};
    use cobordum_domain::{
        budget::{Budget, BudgetInterval, BudgetScope, check_budget_enforcement},
        error::ErrorCode,
        usage::{BucketPlan, Interval},
    };
    use rust_decimal::Decimal;
    let project = PublicId::new(IdKind::Project);
    let agent = PublicId::new(IdKind::Agent);
    let profile = PublicId::new(IdKind::AgentProfile);
    let slots = |id: PublicId| {
        [
            None,
            Some(id),
            Some(PublicId::new(id.kind())),
            Some(PublicId::new(IdKind::User)),
        ]
    };
    let base = Budget {
        id: PublicId::new(IdKind::Budget),
        org_id: PublicId::new(IdKind::Organization),
        project_id: None,
        agent_id: None,
        agent_profile_id: None,
        scope: BudgetScope::Org,
        interval: BudgetInterval::Month,
        amount_usd: Decimal::TEN,
        reserve_estimated_cost: false,
        created_at: DateTime::<Utc>::UNIX_EPOCH,
        updated_at: DateTime::<Utc>::UNIX_EPOCH,
    };
    // Empty, equal, unequal and wrong-kind slots span all results of the
    // equality and kind tests. Calls without a profile need their own case.
    for scope in [
        BudgetScope::Org,
        BudgetScope::Project,
        BudgetScope::Profile,
        BudgetScope::Agent,
    ] {
        for (p, project_id) in slots(project).into_iter().enumerate() {
            for (f, agent_profile_id) in slots(profile).into_iter().enumerate() {
                for (r, agent_id) in slots(agent).into_iter().enumerate() {
                    let b = Budget {
                        scope,
                        project_id,
                        agent_profile_id,
                        agent_id,
                        ..base.clone()
                    };
                    let valid = b.validate_scope().is_ok();
                    for has_profile in [true, false] {
                        let covered =
                            valid && b.covers(project, agent, has_profile.then_some(profile));
                        row(
                            10,
                            "budget_scope",
                            format!(
                                "(and (= (well-scoped {scope:?}Budget {p} {f} {r}) {valid}) (= (covers-call {scope:?}Budget {p} {f} {r} {has_profile}) {covered}))"
                            ),
                        );
                        // Only the two Agent slots can equal the caller.
                        // For other slots only "not equal" is reachable.
                        let child = PublicId::new(IdKind::Agent);
                        let target = agent_id.filter(|id| id.kind() == IdKind::Agent);
                        for caller in std::iter::once(child).chain(target) {
                            let direct = agent_id == Some(caller);
                            let applies = valid
                                && b.covers_turn(
                                    project,
                                    agent,
                                    has_profile.then_some(profile),
                                    caller,
                                );
                            row(
                                10,
                                "budget_turn",
                                format!(
                                    "(= (covers-turn {scope:?}Budget {p} {f} {r} {has_profile} {direct}) {applies})"
                                ),
                            );
                        }
                    }
                }
            }
        }
    }
    for active in [true, false] {
        for free in [true, false] {
            for priced in [true, false] {
                for s in [0, 9, 10, 11] {
                    for t in [0, 9, 10, 11] {
                        let other = Budget {
                            scope: BudgetScope::Project,
                            project_id: Some(project),
                            ..base.clone()
                        };
                        let applicable =
                            [(base.clone(), Decimal::from(s)), (other, Decimal::from(t))];
                        let result = check_budget_enforcement(
                            if active { &applicable } else { &[] },
                            free,
                            priced,
                        );
                        let code = match result.map_err(|e| e.code) {
                            Ok(()) => 0,
                            Err(ErrorCode::BudgetModelUnpriced) => 1,
                            Err(ErrorCode::BudgetReached) => 2,
                            Err(_) => 3,
                        };
                        row(
                            10,
                            "admission",
                            format!(
                                "(= (admission {active} {free} {priced} {s} 10 {t} 10) {code})"
                            ),
                        );
                    }
                }
            }
        }
    }
    // Half-hour samples include instants before, on and after a boundary.
    let at = |step: i64| DateTime::<Utc>::UNIX_EPOCH + Duration::minutes(step * 30);
    for a in 0..5 {
        for width in [1, 2, 3, 4] {
            let from = 2 * a;
            let to = from + width * 2;
            let plan = BucketPlan::new(at(from), at(to), chrono_tz::UTC, Some(Interval::Hour));
            for t in 0..15 {
                // In the model the positive indexes are one-based. Zero
                // denotes an out-of-window instant and 255 a plan error.
                let value = plan
                    .as_ref()
                    .map_or(255, |p| p.index(at(t)).map_or(0, |i| i + 1));
                row(
                    10,
                    "window",
                    format!(
                        "(= (ite (in-window {t} {from} {to}) (+ 1 (div (- {t} {from}) 2)) 0) {value})"
                    ),
                );
            }
        }
    }
}
