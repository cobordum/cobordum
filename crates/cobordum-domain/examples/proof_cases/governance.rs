//! Connect normalized permissions, relation checks, dependency ranking and
//! descendant closure to the deployed pure domain functions.
use std::collections::BTreeMap;

use super::row;
use cobordum_domain::{
    agent_config::PeerAgentsConfig,
    interaction::{
        InteractionAnswer, InteractionForm, InteractionResolution, is_permission_approved,
    },
    public_id::{IdKind, PublicId},
    swarm::{
        AgentIdentityView, InterAgentAction, authorize_inter_agent_action, classify_agent_relation,
        collect_descendant_ids, is_descendant_of, validate_swarm_dag,
    },
};

fn permission_answer(form: &InteractionForm, answers: Vec<InteractionAnswer>) {
    let count = answers.len();
    let first = answers.first();
    let choices = first.map_or(0, |answer| answer.option_indices.len());
    let index = first
        .and_then(|a| a.option_indices.first())
        .copied()
        .unwrap_or(0);
    let text = first
        .and_then(|a| a.text.as_deref())
        .is_some_and(|s| !s.trim().is_empty());
    let observed = form.normalize_resolution(&InteractionResolution { answers });
    let (answer, expected) = match observed {
        Err(_) => ("Invalid", "TsAwaitingApproval"),
        Ok(r) if is_permission_approved(&r) => ("Allow", "TsReady"),
        Ok(_) => ("Deny", "TsDenied"),
    };
    let args = format!("{count} {choices} {index} {text}");
    row(
        4,
        "permission_form",
        format!(
            "(and (= (normalize {args}) {answer}) (permission_step AlwaysAsk CallerModel 1 (Response 1 IkPermission true {args}) TsAwaitingApproval {expected}))"
        ),
    );
}

fn permissions() {
    let form = InteractionForm::permission_form("example", "{}", None);
    permission_answer(&form, vec![]);
    for option_indices in [
        vec![],
        vec![0],
        vec![1],
        vec![2],
        vec![usize::MAX],
        vec![0, 1],
        vec![1, 0],
        vec![0, 0, 1],
    ] {
        for text in ["  \t", "  reason  "] {
            let item = InteractionAnswer {
                option_indices: option_indices.clone(),
                text: Some(text.to_owned()),
            };
            for count in [1, 2] {
                permission_answer(&form, vec![item.clone(); count]);
            }
        }
    }
}

fn agent() -> PublicId {
    PublicId::new(IdKind::Agent)
}

fn relations() {
    let caller = AgentIdentityView {
        id: agent(),
        org_id: PublicId::new(IdKind::Organization),
        project_id: PublicId::new(IdKind::Project),
        root_agent_id: agent(),
        parent_agent_id: None,
        agent_profile_id: None,
        depth: 0,
        is_active: true,
    };
    let profile = PublicId::new(IdKind::AgentProfile);
    for flags in 0u8..128 {
        let same_org = flags & 1 != 0;
        let same_project = flags & 2 != 0;
        let same_agent = flags & 4 != 0;
        let direct = flags & 8 != 0;
        let same_root = flags & 16 != 0;
        let descendant = flags & 32 != 0;
        let active = flags & 64 != 0;
        let target = AgentIdentityView {
            id: if same_agent { caller.id } else { agent() },
            org_id: if same_org {
                caller.org_id
            } else {
                PublicId::new(IdKind::Organization)
            },
            project_id: if same_project {
                caller.project_id
            } else {
                PublicId::new(IdKind::Project)
            },
            root_agent_id: if same_root {
                caller.root_agent_id
            } else {
                agent()
            },
            parent_agent_id: direct.then_some(caller.id),
            agent_profile_id: Some(profile),
            depth: 1,
            is_active: active,
        };
        // One absent configuration and every flag combination on a present one.
        for mode in 0..=8 {
            let has_config = mode != 8;
            let all = mode & 1 != 0;
            let by_id = mode & 2 != 0;
            let by_profile = mode & 4 != 0;
            let peers = has_config.then(|| PeerAgentsConfig {
                all_project_agents: all,
                agent_ids: vec![if by_id { target.id } else { agent() }.encode()],
                agent_profile_ids: vec![
                    if by_profile {
                        profile
                    } else {
                        PublicId::new(IdKind::AgentProfile)
                    }
                    .encode(),
                ],
            });
            let projection = format!(
                "(relation_for {same_org} {same_project} {same_agent} {direct} {same_root} {descendant} (mk-peer-access {has_config} {all} {by_id} {by_profile}))"
            );
            let relation = classify_agent_relation(&caller, &target, peers.as_ref(), descendant);
            for action in [
                InterAgentAction::List,
                InterAgentAction::Read,
                InterAgentAction::SendMessage,
                InterAgentAction::Stop,
            ] {
                let allowed = authorize_inter_agent_action(
                    &caller,
                    &target,
                    peers.as_ref(),
                    descendant,
                    action,
                );
                if let Ok(granted) = allowed.as_ref() {
                    assert_eq!(*granted, relation);
                }
                row(
                    8,
                    "relations",
                    format!(
                        "(let ((r {projection})) (and (= r Rel{relation:?}) (= (permits r {active} Ia{action:?}) {})))",
                        allowed.is_ok()
                    ),
                );
            }
        }
    }
}

fn graphs() {
    let nodes = ["a", "b", "c"];
    for mask in 0..(1 << 9) {
        let mut deps = BTreeMap::new();
        let mut edges = Vec::new();
        for (i, node) in nodes.iter().enumerate() {
            let mut required = Vec::new();
            for (j, dep) in nodes.iter().enumerate() {
                let edge = mask & (1 << (3 * i + j)) != 0;
                edges.push(edge.to_string());
                if edge {
                    required.push(dep.to_string());
                }
            }
            deps.insert(node.to_string(), required);
        }
        let comparison = match validate_swarm_dag(&deps) {
            Ok(order) => {
                assert_eq!(order.len(), nodes.len());
                let [a, b, c] = nodes.map(|node| {
                    order
                        .iter()
                        .position(|name| name == node)
                        .unwrap_or_else(|| panic!("missing {node} in {order:?}"))
                });
                format!("(and (sortable3 g) (ranks3 g {a} {b} {c}))")
            }
            Err(_) => "(not (sortable3 g))".to_owned(),
        };
        row(
            8,
            "dag",
            format!("(let ((g (Edges {}))) {comparison})", edges.join(" ")),
        );
    }

    // All parent maps over three agents, including cycles and missing links.
    let ids = [agent(), agent(), agent()];
    for mask in 0..64 {
        let parents = [mask % 4, (mask / 4) % 4, mask / 16];
        let pairs = [0, 1, 2].map(|i| (ids[i], ids.get(parents[i]).copied()));
        let parent_map = pairs.into_iter().collect();
        let children = collect_descendant_ids(ids[0], &pairs);
        let [a, b, c] = parents;
        for (i, id) in ids.iter().enumerate() {
            let member = children.contains(id);
            let branch = is_descendant_of(ids[0], *id, &parent_map);
            row(
                8,
                "descendants",
                format!("(= (descendant3 {i} {a} {b} {c}) {member} {branch})"),
            );
        }
    }
}

pub(super) fn cases() {
    permissions();
    relations();
    graphs();
}
