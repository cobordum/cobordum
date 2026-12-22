; =============================================================================
; Proof 08: Multi-Agent Swarm Governance, Spawn Quotas & Lineage Safety
; =============================================================================
; Models selected pure functions and postconditions from:
;   - crates/cobordum-domain/src/swarm.rs
;   - crates/cobordum-domain/src/agent_config.rs
;   - crates/cobordum-domain/src/sandbox_contract.rs
;   - crates/cobordum-app/src/swarm_service.rs
;   - crates/cobordum-app/src/agent_runtime_service.rs
;
; Verifies:
;   (8a) Inter-Agent Tenant Isolation:
;        classify_agent_relation and authorize_inter_agent_action NEVER
;        authorize List, Read, SendMessage, or Stop across different org_id OR
;        different project_id, even when all_project_agents=true,
;        target_in_agent_ids=true, target_is_descendant=true, and
;        target_is_active=true.
;   (8b) Stop-Agent Ancestor-Only Enforcement:
;        authorize_inter_agent_action(..., Stop) is NEVER permitted for
;        SelfAgent, AuthorizedPeer, or Unauthorized — ONLY for DirectChild or
;        Descendant within the same org+project (even with all_project_agents,
;        agent_ids, and agent_profile_ids all matching).
;   (8c) No Message to Inactive/Archived Agent:
;        authorize_inter_agent_action(..., SendMessage) NEVER permits messaging
;        an inactive/archived agent (target_is_active = false), regardless of
;        DirectChild, Descendant, or AuthorizedPeer relation.
;   (8d) Spawn Quota Hard Bounds (Fork-Bomb Impossibility):
;        check_spawn_quota NEVER permits spawning when caller_depth >= 8 or
;        caller_depth >= effective_max_depth, swarm_total_agents >= 64 or
;        swarm_total_agents >= max_swarm_agents, active_children_total >=
;        max_subagents, or active_children_for_key >= max_instances_for_key;
;        and every permitted spawn preserves child_depth <= 8 and
;        swarm_total_agents + 1 <= 64.
;   (8e) Subagent Privilege Stripping, Dual-Map & Recompilation Depth Cap:
;        derive_subagent_config ALWAYS strips agents, interaction_handlers,
;        git_credentials, and int__*, list_interaction_handlers,
;        set_interaction_handler, list_github_repositories from BOTH
;        definition.tools AND effective_tools; at child_depth >=
;        effective_max_depth, ALWAYS strips subagents, max_subagents, and all
;        5 depth-cap tools (spawn_agent, stop_agent, list_agents, read_agent,
;        send_agent_message) from BOTH definition.tools AND effective_tools;
;        and ALL stripped tools remain absent after recompilation via
;        compile_agent_config_definition and inductively at depth + 1.
;   (8f) Swarm DAG Strict Acyclicity:
;        Under Kahn's topological rank postcondition dep(u, v) => rank(v) <
;        rank(u) from validate_swarm_dag, NO nonempty dependency path
;        can return to its starting node.
;   (8g) Cascade Archive Zero Active Orphans:
;        When stop_agent(archive=true) archives target and all descendants
;        collected by collect_descendant_ids, NO agent in target's subtree
;        (target, direct child, grandchild, great-grandchild, or any reachable
;        descendant) can remain Active.
;   (8h) Non-Vacuity & Reachability Sanity Check:
;        Certifies by refutation that a concrete valid coordinator->child spawn,
;        peer read/message, ancestor->child message/stop, and sub-cap child
;        config derivation + recompilation scenario MUST be permitted
;        simultaneously (proving the formal model is non-vacuous).
;   (8i) Taint Monotonicity & No Laundering Across Multi-Hop Agent Boundaries:
;        Under the 3-point join-semilattice TaintTrusted < TaintInternal <
;        TaintUntrusted (join_taint), propagating taint across spawn_agent /
;        send_agent_message is monotone and Untrusted-absorbing: NO
;        multi-hop sequence (hop1 -> hop2 -> hop3) can ever downgrade
;        Untrusted taint back to Trusted or Internal.
;   (8j) Swarm all_peers Strict Cross-Swarm Isolation (H2):
;        Swarm peer wiring compiles all_peers=true to all_project_agents=false
;        + agent_profile_ids=swarm_profiles, so an all_peers=true swarm agent
;        can NEVER authorize List, Read, SendMessage, or Stop on any unrelated
;        non-descendant agent in the SAME org & SAME project whose profile is
;        not in swarm_profiles.
;   (8k) Archived State Irreversibility Under In-Flight Turn Completion (C1):
;        Once persistent storage transitions an agent to StArchived, NO
;        in-flight turn completion or tool attempt can EVER resurrect
;        next_state=StActive or permit spawn_agent to succeed.
;   (8l) Sandbox Isolation Mode Upgrade-Only Composition:
;        Across 3 composition layers (cli_override, manifest_mode, agent_mode),
;        merge_sandbox_mode is strictly upgrade-only: if ANY layer specifies
;        SmDualSandbox, the effective mode is ALWAYS SmDualSandbox and can
;        NEVER be downgraded to SmDirect or SmNone.
; =============================================================================

(set-logic ALL)

; -----------------------------------------------------------------------------
; 1. Inter-Agent Governance Domain (mirrors cobordum-domain/src/swarm.rs)
; -----------------------------------------------------------------------------
(declare-sort AgentId 0)
(declare-sort OrgId 0)
(declare-sort ProjectId 0)
(declare-sort ProfileId 0)

(declare-datatypes ((InterAgentAction 0)) (
  ((IaList) (IaRead) (IaSendMessage) (IaStop))
))

(declare-datatypes ((AgentRelation 0)) (
  (
    (RelSelfAgent)
    (RelDirectChild)
    (RelDescendant)
    (RelAuthorizedPeer)
    (RelUnauthorized)
  )
))

(declare-datatypes ((AgentView 0)) (
  ((mk-agent-view
    (av_id AgentId)
    (av_org OrgId)
    (av_project ProjectId)
    (av_root AgentId)
    (av_has_parent Bool)
    (av_parent AgentId)
    (av_depth Int)
    (av_active Bool)))
))

; Projection of Option<&PeerAgentsConfig> evaluated against target
(declare-datatypes ((PeerAccessView 0)) (
  ((mk-peer-access
    (pa_has_config Bool)
    (pa_all_project_agents Bool)
    (pa_target_in_agent_ids Bool)
    (pa_target_profile_match Bool)))
))

; Equality and membership tests are the only observations of the IDs.
; The compiled probe supplies real PublicIds, including unrelated IDs,
; and compares the full Boolean decision table to these two functions.
(define-fun relation_for
    ((same_org Bool) (same_project Bool) (same_agent Bool) (direct Bool)
     (same_root Bool) (descendant Bool) (peers PeerAccessView)) AgentRelation
  (ite (not (and same_org same_project)) RelUnauthorized
  (ite same_agent RelSelfAgent
  (ite direct RelDirectChild
  (ite (and descendant same_root) RelDescendant
  (ite (and (pa_has_config peers)
            (or (pa_all_project_agents peers)
                (pa_target_in_agent_ids peers)
                (pa_target_profile_match peers)))
       RelAuthorizedPeer RelUnauthorized))))))

(define-fun permits ((rel AgentRelation) (active Bool) (action InterAgentAction)) Bool
  (let ((child (or (= rel RelDirectChild) (= rel RelDescendant))))
    (ite (= action IaStop) child
         (and (or child (= rel RelAuthorizedPeer))
              (or (distinct action IaSendMessage) active)))))

(define-fun classify_agent_relation
    ((caller AgentView) (target AgentView) (peers PeerAccessView)
     (target_is_descendant Bool)) AgentRelation
  (relation_for (= (av_org caller) (av_org target))
                (= (av_project caller) (av_project target))
                (= (av_id caller) (av_id target))
                (and (av_has_parent target) (= (av_parent target) (av_id caller)))
                (= (av_root target) (av_root caller))
                target_is_descendant peers))

(define-fun authorize_inter_agent_action
    ((caller AgentView) (target AgentView) (peers PeerAccessView)
     (target_is_descendant Bool) (action InterAgentAction)) Bool
  (permits (classify_agent_relation caller target peers target_is_descendant)
           (av_active target) action))

; =============================================================================
; THEOREM 8a: Inter-Agent Tenant Isolation
; classify_agent_relation and authorize_inter_agent_action NEVER authorize
; List, Read, SendMessage, or Stop across different org_id OR different
; project_id — universally across all peer/lineage/active flags (including
; all_project_agents=true, target_in_agent_ids=true, target_is_descendant=true,
; target_is_active=true, and even forged parent/root IDs).
; =============================================================================
(echo "THEOREM 8a_inter_agent_tenant_isolation: Cross-org or cross-project inter-agent actions are always Unauthorized and denied for List, Read, SendMessage, and Stop")
(push)
(declare-const caller AgentView)
(declare-const target AgentView)
(declare-const peers PeerAccessView)
(declare-const target_is_descendant Bool)
(declare-const any_action InterAgentAction)

; Cross-tenant precondition: different org_id OR different project_id
(assert (or (not (= (av_org caller) (av_org target)))
            (not (= (av_project caller) (av_project target)))))

; Negated tenant isolation: classified as non-Unauthorized OR any action allowed
(assert (or
  (not (= (classify_agent_relation caller target peers target_is_descendant)
          RelUnauthorized))
  (authorize_inter_agent_action caller target peers target_is_descendant IaList)
  (authorize_inter_agent_action caller target peers target_is_descendant IaRead)
  (authorize_inter_agent_action caller target peers target_is_descendant IaSendMessage)
  (authorize_inter_agent_action caller target peers target_is_descendant IaStop)
  (authorize_inter_agent_action caller target peers target_is_descendant any_action)
))
(check-sat)
(pop)

; =============================================================================
; THEOREM 8b: Stop-Agent Ancestor-Only Enforcement
; authorize_inter_agent_action(..., Stop) is NEVER allowed for SelfAgent,
; AuthorizedPeer, or Unauthorized — ONLY for DirectChild or Descendant within
; the same org and project (even when all_project_agents=true and target is in
; agent_ids and agent_profile_ids).
; =============================================================================
(echo "THEOREM 8b_stop_agent_ancestor_only: Stop is never allowed for SelfAgent, AuthorizedPeer, or Unauthorized — only same-tenant DirectChild or Descendant")
(push)
(declare-const caller AgentView)
(declare-const target AgentView)
(declare-const peers PeerAccessView)
(declare-const target_is_descendant Bool)
(declare-const rel AgentRelation)

(assert (= rel (classify_agent_relation caller target peers target_is_descendant)))

; Negated ancestor-only safety: Stop authorized outside same-tenant child/descendant
(assert (authorize_inter_agent_action caller target peers target_is_descendant IaStop))
(assert (or
  (= rel RelSelfAgent)
  (= rel RelAuthorizedPeer)
  (= rel RelUnauthorized)
  (not (or (= rel RelDirectChild) (= rel RelDescendant)))
  (not (= (av_org caller) (av_org target)))
  (not (= (av_project caller) (av_project target)))
  (and (not (and (av_has_parent target) (= (av_parent target) (av_id caller))))
       (not (and target_is_descendant (= (av_root target) (av_root caller)))))
))
(check-sat)
(pop)

; =============================================================================
; THEOREM 8c: No Message to Archived/Inactive Agent
; authorize_inter_agent_action(..., SendMessage) NEVER allows messaging an
; inactive/archived agent (target_is_active = false), regardless of whether
; target is a DirectChild, Descendant, or AuthorizedPeer.
; =============================================================================
(echo "THEOREM 8c_no_message_to_archived_agent: SendMessage is never authorized when target_is_active is false regardless of relation")
(push)
(declare-const caller AgentView)
(declare-const target AgentView)
(declare-const peers PeerAccessView)
(declare-const target_is_descendant Bool)

(assert (not (av_active target)))

; Negated safety: SendMessage authorized to an inactive/archived agent
(assert (authorize_inter_agent_action
          caller target peers target_is_descendant IaSendMessage))
(check-sat)
(pop)

; -----------------------------------------------------------------------------
; 2. Spawn Quota Domain (mirrors swarm::check_spawn_quota & agent_config.rs)
; -----------------------------------------------------------------------------
(define-fun DEFAULT_SUBAGENT_DEPTH () Int 1)
(define-fun MAX_SUBAGENT_DEPTH () Int 8)
(define-fun MAX_SWARM_AGENTS () Int 64)

(define-fun int_min ((a Int) (b Int)) Int
  (ite (<= a b) a b)
)

(declare-datatypes ((SpawnQuotaInput 0)) (
  ((mk-spawn-quota
    (sq_caller_depth Int)
    (sq_effective_max_depth Int)
    (sq_active_children_total Int)
    (sq_has_max_subagents Bool)
    (sq_max_subagents Int)
    (sq_active_children_for_key Int)
    (sq_has_max_instances Bool)
    (sq_max_instances_for_key Int)
    (sq_swarm_total_agents Int)
    (sq_max_swarm_agents Int)))
))

; Exact 1:1 translation of swarm::check_spawn_quota (Ok => true)
(define-fun check_spawn_quota ((q SpawnQuotaInput)) Bool
  (let ((effective_max (int_min (sq_effective_max_depth q) MAX_SUBAGENT_DEPTH))
        (effective_swarm_cap (int_min (sq_max_swarm_agents q) MAX_SWARM_AGENTS)))
    (and
      (< (sq_caller_depth q) effective_max)
      (< (sq_swarm_total_agents q) effective_swarm_cap)
      (=> (sq_has_max_subagents q)
          (< (sq_active_children_total q) (sq_max_subagents q)))
      (=> (sq_has_max_instances q)
          (< (sq_active_children_for_key q) (sq_max_instances_for_key q)))
    ))
)

; =============================================================================
; THEOREM 8d: Spawn Quota Hard Bounds (Fork-Bomb Impossibility)
; check_spawn_quota NEVER permits spawning when any depth, swarm cardinality,
; total child, or per-key instance bound is reached or exceeded; and every
; permitted spawn maintains child_depth <= 8 and swarm_total_agents + 1 <= 64.
; =============================================================================
(echo "THEOREM 8d_spawn_quota_hard_bounds: check_spawn_quota strictly enforces MAX_SUBAGENT_DEPTH (8), MAX_SWARM_AGENTS (64), max_subagents, and max_instances")
(push)
(declare-const q SpawnQuotaInput)

; Non-negative u32 domain constraints matching Rust SpawnQuotaInput
(assert (>= (sq_caller_depth q) 0))
(assert (>= (sq_effective_max_depth q) 0))
(assert (>= (sq_active_children_total q) 0))
(assert (>= (sq_max_subagents q) 0))
(assert (>= (sq_active_children_for_key q) 0))
(assert (>= (sq_max_instances_for_key q) 0))
(assert (>= (sq_swarm_total_agents q) 0))
(assert (>= (sq_max_swarm_agents q) 0))

; Negated safety: spawn admitted while violating any hard or configured quota
(assert (check_spawn_quota q))
(assert (or
  (>= (sq_caller_depth q) MAX_SUBAGENT_DEPTH)
  (>= (sq_caller_depth q) (sq_effective_max_depth q))
  (> (+ (sq_caller_depth q) 1) MAX_SUBAGENT_DEPTH)
  (>= (sq_swarm_total_agents q) MAX_SWARM_AGENTS)
  (>= (sq_swarm_total_agents q) (sq_max_swarm_agents q))
  (> (+ (sq_swarm_total_agents q) 1) MAX_SWARM_AGENTS)
  (and (sq_has_max_subagents q)
       (>= (sq_active_children_total q) (sq_max_subagents q)))
  (and (sq_has_max_instances q)
       (>= (sq_active_children_for_key q) (sq_max_instances_for_key q)))
))
(check-sat)
(pop)

; -----------------------------------------------------------------------------
; 3. Subagent Config Derivation & Recompilation Domain
;    (mirrors agent_config::derive_subagent_config & compile_agent_config_definition)
; -----------------------------------------------------------------------------
(declare-datatypes ((ToolFlags 0)) (
  ((mk-tool-flags
    (tf_int_prefix Bool)
    (tf_list_interaction_handlers Bool)
    (tf_set_interaction_handler Bool)
    (tf_list_github_repositories Bool)
    (tf_spawn_agent Bool)
    (tf_stop_agent Bool)
    (tf_list_agents Bool)
    (tf_read_agent Bool)
    (tf_send_agent_message Bool)))
))

(declare-datatypes ((CompiledConfigView 0)) (
  ((mk-config-view
    (cfg_has_agents Bool)
    (cfg_has_interaction_handlers Bool)
    (cfg_has_git_credentials Bool)
    (cfg_has_subagents Bool)
    (cfg_has_max_subagents Bool)
    (cfg_has_max_depth Bool)
    (cfg_max_depth Int)
    (cfg_def_tools ToolFlags)
    (cfg_eff_tools ToolFlags)))
))

(define-fun config_effective_max_depth ((cfg CompiledConfigView)) Int
  (int_min
    (ite (cfg_has_max_depth cfg) (cfg_max_depth cfg) DEFAULT_SUBAGENT_DEPTH)
    MAX_SUBAGENT_DEPTH)
)

; Exact 1:1 translation of is_stripped_subagent_tool + DEPTH_CAP_STRIPPED_TOOLS removal
(define-fun strip_tool_flags ((tf ToolFlags) (at_or_over_cap Bool)) ToolFlags
  (mk-tool-flags
    false                                                 ; !starts_with("int__")
    false                                                 ; != "list_interaction_handlers"
    false                                                 ; != "set_interaction_handler"
    false                                                 ; != "list_github_repositories"
    (ite at_or_over_cap false (tf_spawn_agent tf))        ; remove("spawn_agent")
    (ite at_or_over_cap false (tf_stop_agent tf))         ; remove("stop_agent")
    (ite at_or_over_cap false (tf_list_agents tf))        ; remove("list_agents")
    (ite at_or_over_cap false (tf_read_agent tf))         ; remove("read_agent")
    (ite at_or_over_cap false (tf_send_agent_message tf))) ; remove("send_agent_message")
)

; Exact 1:1 translation of agent_config::derive_subagent_config (strips BOTH definition.tools and effective_tools)
(define-fun derive_subagent_config
    ((base CompiledConfigView) (child_depth Int)) CompiledConfigView
  (let ((eff_max (config_effective_max_depth base)))
    (let ((at_or_over_cap (>= child_depth eff_max)))
      (mk-config-view
        false                                                      ; definition.agents = None
        false                                                      ; definition.interaction_handlers = None
        false                                                      ; definition.git_credentials = None
        (ite at_or_over_cap false (cfg_has_subagents base))        ; definition.subagents = None
        (ite at_or_over_cap false (cfg_has_max_subagents base))    ; definition.max_subagents = None
        (cfg_has_max_depth base)
        (cfg_max_depth base)
        (strip_tool_flags (cfg_def_tools base) at_or_over_cap)     ; definition.tools stripped
        (strip_tool_flags (cfg_eff_tools base) at_or_over_cap))))  ; effective_tools stripped
)

; Exact 1:1 translation of compile_agent_config_definition implicit tool injection
(define-fun recompile_config ((cfg CompiledConfigView)) CompiledConfigView
  (let ((dt (cfg_def_tools cfg)))
    (mk-config-view
      (cfg_has_agents cfg)
      (cfg_has_interaction_handlers cfg)
      (cfg_has_git_credentials cfg)
      (cfg_has_subagents cfg)
      (cfg_has_max_subagents cfg)
      (cfg_has_max_depth cfg)
      (cfg_max_depth cfg)
      dt
      (mk-tool-flags
        (tf_int_prefix dt)
        (tf_list_interaction_handlers dt)
        (tf_set_interaction_handler dt)
        (or (tf_list_github_repositories dt) (cfg_has_git_credentials cfg))
        (or (tf_spawn_agent dt) (cfg_has_subagents cfg))
        (or (tf_stop_agent dt) (cfg_has_subagents cfg))
        (or (tf_list_agents dt) (cfg_has_subagents cfg) (cfg_has_agents cfg))
        (or (tf_read_agent dt) (cfg_has_subagents cfg) (cfg_has_agents cfg))
        (or (tf_send_agent_message dt) (cfg_has_subagents cfg) (cfg_has_agents cfg)))))
)

(define-fun has_any_always_stripped_tool ((tf ToolFlags)) Bool
  (or (tf_int_prefix tf)
      (tf_list_interaction_handlers tf)
      (tf_set_interaction_handler tf)
      (tf_list_github_repositories tf))
)

(define-fun has_any_depth_cap_tool ((tf ToolFlags)) Bool
  (or (tf_spawn_agent tf)
      (tf_stop_agent tf)
      (tf_list_agents tf)
      (tf_read_agent tf)
      (tf_send_agent_message tf))
)

(define-fun config_leaks_always_stripped ((cfg CompiledConfigView)) Bool
  (or (cfg_has_agents cfg)
      (cfg_has_interaction_handlers cfg)
      (cfg_has_git_credentials cfg)
      (has_any_always_stripped_tool (cfg_def_tools cfg))
      (has_any_always_stripped_tool (cfg_eff_tools cfg)))
)

(define-fun config_leaks_depth_cap ((cfg CompiledConfigView)) Bool
  (or (cfg_has_subagents cfg)
      (cfg_has_max_subagents cfg)
      (has_any_depth_cap_tool (cfg_def_tools cfg))
      (has_any_depth_cap_tool (cfg_eff_tools cfg)))
)

; =============================================================================
; THEOREM 8e: Subagent Privilege Stripping, Dual-Map & Recompilation Depth Cap
; derive_subagent_config ALWAYS strips agents, interaction_handlers,
; git_credentials, and int__*, list_interaction_handlers,
; set_interaction_handler, list_github_repositories from BOTH definition.tools
; AND effective_tools; AND when child_depth >= effective_max_depth (or >= 8,
; or max_depth=None defaulting to 1), ALWAYS strips subagents, max_subagents,
; and ALL 5 depth-cap tools (spawn_agent, stop_agent, list_agents, read_agent,
; send_agent_message) from BOTH definition.tools AND effective_tools — and ALL
; stripped privileges remain absent after re-compilation via
; compile_agent_config_definition AND inductively at child_depth + 1.
; =============================================================================
(echo "THEOREM 8e_subagent_privilege_stripping_and_depth_cap: derive_subagent_config strips privileged and depth-cap tools from both definition.tools and effective_tools, preserved across recompilation and depth+1")
(push)
(declare-const base CompiledConfigView)
(declare-const child_depth Int)
(declare-const child CompiledConfigView)
(declare-const child_recompiled CompiledConfigView)
(declare-const grandchild CompiledConfigView)
(declare-const grandchild_recompiled CompiledConfigView)

(assert (>= child_depth 1))
(assert (= child (derive_subagent_config base child_depth)))
(assert (= child_recompiled (recompile_config child)))
(assert (= grandchild (derive_subagent_config child_recompiled (+ child_depth 1))))
(assert (= grandchild_recompiled (recompile_config grandchild)))

; Negated privilege stripping, recompilation non-resurrection, or inductive depth cap
(assert (or
  ; Always-stripped sections or tools present in definition.tools or effective_tools
  (config_leaks_always_stripped child)
  (config_leaks_always_stripped child_recompiled)
  (config_leaks_always_stripped grandchild)
  (config_leaks_always_stripped grandchild_recompiled)
  ; Effective max_depth cannot be escalated by derivation or recompilation
  (not (= (config_effective_max_depth child) (config_effective_max_depth base)))
  (not (= (config_effective_max_depth child_recompiled) (config_effective_max_depth base)))
  ; At or above effective_max_depth, subagents/max_subagents and all 5 depth-cap tools absent across both maps, recompilation, and grandchild
  (and (>= child_depth (config_effective_max_depth base))
       (or (config_leaks_depth_cap child)
           (config_leaks_depth_cap child_recompiled)
           (config_leaks_depth_cap grandchild)
           (config_leaks_depth_cap grandchild_recompiled)))
  ; At or above global MAX_SUBAGENT_DEPTH (8), depth-cap tools absent regardless of configured max_depth
  (and (>= child_depth MAX_SUBAGENT_DEPTH)
       (or (config_leaks_depth_cap child)
           (config_leaks_depth_cap child_recompiled)
           (config_leaks_depth_cap grandchild)
           (config_leaks_depth_cap grandchild_recompiled)))
  ; When max_depth is unspecified (defaults to 1), any child (depth >= 1) loses all depth-cap privileges even after recompilation
  (and (not (cfg_has_max_depth base))
       (or (config_leaks_depth_cap child)
           (config_leaks_depth_cap child_recompiled)))
))
(check-sat)
(pop)

; -----------------------------------------------------------------------------
; 4. Swarm DAG Acyclicity Domain (mirrors swarm::validate_swarm_dag)
; -----------------------------------------------------------------------------
(declare-sort SwarmNode 0)

; A node's dependencies must precede it in the returned order.
(define-fun precedes ((edge Bool) (node Int) (dependency Int)) Bool
  (=> edge (< dependency node)))

; Finite adapter for validate_swarm_dag. All 2^9 edge sets, including
; self-dependencies. A graph is sortable iff some permutation is valid.
(declare-datatype Graph3 ((Edges (aa Bool) (ab Bool) (ac Bool) (ba Bool) (bb Bool)
                                 (bc Bool) (ca Bool) (cb Bool) (cc Bool))))
(define-fun ranks3 ((g Graph3) (a Int) (b Int) (c Int)) Bool
  (and (distinct a b c) (<= 0 a 2) (<= 0 b 2) (<= 0 c 2)
       (precedes (aa g) a a) (precedes (ab g) a b) (precedes (ac g) a c)
       (precedes (ba g) b a) (precedes (bb g) b b) (precedes (bc g) b c)
       (precedes (ca g) c a) (precedes (cb g) c b) (precedes (cc g) c c)))
(define-fun sortable3 ((g Graph3)) Bool
  (or (ranks3 g 0 1 2) (ranks3 g 0 2 1) (ranks3 g 1 0 2)
      (ranks3 g 1 2 0) (ranks3 g 2 0 1) (ranks3 g 2 1 0)))

; THEOREM 8f. A nonempty path following dependency edges ends at a
; strictly smaller rank than its origin. Base: the current node is the
; origin. Step: the path to the current node already decreased the rank.
; A cycle of any finite length would violate the induction invariant.
(echo "THEOREM 8f_swarm_dag_strict_acyclicity: Strictly decreasing dependency ranks exclude cycles of any finite length")
(push)
(declare-fun dep (SwarmNode SwarmNode) Bool)
(declare-fun topo_rank (SwarmNode) Int)
(declare-const origin SwarmNode)
(declare-const current SwarmNode)
(declare-const next SwarmNode)
(assert (forall ((u SwarmNode) (v SwarmNode))
  (precedes (dep u v) (topo_rank u) (topo_rank v))))
(assert (or (= current origin) (< (topo_rank current) (topo_rank origin))))
(assert (dep current next))
(assert (or (= next origin) (>= (topo_rank next) (topo_rank origin))))
(check-sat)
(pop)

; -----------------------------------------------------------------------------
; 5. Cascade Archive Subtree Domain (mirrors swarm::collect_descendant_ids)
; -----------------------------------------------------------------------------
(declare-datatypes ((AgentLifecycle 0)) (
  ((AgActive) (AgArchived))
))

; Finite cross-check of the closure assumed below. For three agents,
; a simple strict path to agent 0 has one or two parent links. A missing
; parent (3) remains missing. This also covers malformed cycles.
(define-fun parent3 ((i Int) (a Int) (b Int) (c Int)) Int
  (ite (= i 0) a (ite (= i 1) b (ite (= i 2) c 3))))
(define-fun descendant3 ((i Int) (a Int) (b Int) (c Int)) Bool
  (let ((p (parent3 i a b c)))
    (and (distinct i 0) (or (= p 0) (= (parent3 p a b c) 0)))))

; =============================================================================
; THEOREM 8g: Cascade Archive Zero Active Orphans
; When stop_agent(archive=true) transitions target and all its descendants
; (is_descendant(target, x) computed by collect_descendant_ids) to Archived,
; NO agent in target's subtree (target, direct child, grandchild,
; great-grandchild, or any descendant at arbitrary depth) can remain Active.
; =============================================================================
(echo "THEOREM 8g_cascade_archive_no_active_orphans: Cascading archive of target and all descendants leaves zero Active agents in target's subtree")
(push)
(declare-const target AgentId)
(declare-fun has_parent (AgentId) Bool)
(declare-fun parent_of (AgentId) AgentId)
(declare-fun is_descendant (AgentId AgentId) Bool)
(declare-fun in_subtree (AgentId AgentId) Bool)
(declare-fun status_before (AgentId) AgentLifecycle)
(declare-fun status_after (AgentId) AgentLifecycle)

; Subtree membership = {target} U collect_descendant_ids(target)
(assert (forall ((x AgentId))
  (= (in_subtree target x) (or (= x target) (is_descendant target x)))))

; Transitive parent-child closure captured by BFS in collect_descendant_ids
(assert (forall ((x AgentId))
  (=> (and (has_parent x) (= (parent_of x) target) (not (= x target)))
      (is_descendant target x))))

(assert (forall ((y AgentId) (x AgentId))
  (=> (and (is_descendant target y) (has_parent x) (= (parent_of x) y) (not (= x target)))
      (is_descendant target x))))

; Exact cascade transition of stop_agent(archive=true)
(assert (forall ((x AgentId))
  (= (status_after x)
     (ite (or (= x target) (is_descendant target x))
          AgArchived
          (status_before x)))))

(declare-const c1 AgentId)
(declare-const c2 AgentId)
(declare-const c3 AgentId)
(declare-const anc AgentId)
(declare-const orphan AgentId)

; Negated safety: any node in target's subtree remains Active after cascade archive
(assert (or
  ; Target itself remains Active
  (= (status_after target) AgActive)
  ; Direct child remains Active
  (and (has_parent c1) (= (parent_of c1) target)
       (= (status_after c1) AgActive))
  ; Grandchild remains Active
  (and (has_parent c1) (= (parent_of c1) target)
       (has_parent c2) (= (parent_of c2) c1)
       (= (status_after c2) AgActive))
  ; Great-grandchild remains Active
  (and (has_parent c1) (= (parent_of c1) target)
       (has_parent c2) (= (parent_of c2) c1)
       (has_parent c3) (= (parent_of c3) c2)
       (= (status_after c3) AgActive))
  ; Arbitrary descendant remains Active
  (and (is_descendant target orphan)
       (= (status_after orphan) AgActive))
  ; Inductive orphan check: any active child under any node in target's subtree
  (and (in_subtree target anc)
       (has_parent orphan) (= (parent_of orphan) anc)
       (= (status_after orphan) AgActive))
))
(check-sat)
(pop)

; =============================================================================
; THEOREM 8h: Non-Vacuity & Valid Reachability Sanity Check
; Certifies that our exact authorization, spawn quota, and subagent derivation
; + recompilation definitions are non-vacuous and NOT trivially always-false:
; for a concrete valid same-tenant coordinator->child spawn, peer read/message,
; ancestor->child message/stop, and sub-cap child config derivation scenario,
; ALL valid operations MUST simultaneously evaluate to true (negation is unsat).
; =============================================================================
(echo "THEOREM 8h_swarm_axioms_nontrivial_reachability: Concrete valid coordinator->child spawn, peer read/msg, ancestor stop, and sub-cap config derivation are simultaneously permitted")
(push)
(declare-const org1 OrgId)
(declare-const proj1 ProjectId)
(declare-const coord_id AgentId)
(declare-const child_id AgentId)
(declare-const peer_id AgentId)

(assert (distinct coord_id child_id peer_id))

(declare-const coord AgentView)
(declare-const child AgentView)
(declare-const peer AgentView)
(declare-const coord_peers_for_peer PeerAccessView)
(declare-const coord_peers_none PeerAccessView)
(declare-const quota SpawnQuotaInput)
(declare-const all_tools ToolFlags)
(declare-const base_cfg CompiledConfigView)
(declare-const child_cfg CompiledConfigView)
(declare-const child_recompiled CompiledConfigView)

; Coordinator (root, depth 0, active), DirectChild (depth 1, active), Peer (depth 0, active)
(assert (= coord (mk-agent-view coord_id org1 proj1 coord_id false coord_id 0 true)))
(assert (= child (mk-agent-view child_id org1 proj1 coord_id true  coord_id 1 true)))
(assert (= peer  (mk-agent-view peer_id  org1 proj1 peer_id  false peer_id  0 true)))

; Coordinator explicitly authorizes peer_id in agent_ids; no peer config needed for child
(assert (= coord_peers_for_peer (mk-peer-access true false true false)))
(assert (= coord_peers_none     (mk-peer-access false false false false)))

; Valid quota: depth 0 < 2, 0/4 children, 0/2 instances for key, 1/16 swarm agents
(assert (= quota (mk-spawn-quota 0 2 0 true 4 0 true 2 1 16)))

; Valid base config with max_depth=3 derived at child_depth=1 (< 3) and recompiled
(assert (= all_tools (mk-tool-flags true true true true true true true true true)))
(assert (= base_cfg (mk-config-view true true true true true true 3 all_tools all_tools)))
(assert (= child_cfg (derive_subagent_config base_cfg 1)))
(assert (= child_recompiled (recompile_config child_cfg)))

(declare-const can_spawn Bool)
(declare-const can_read_peer Bool)
(declare-const can_msg_peer Bool)
(declare-const can_stop_child Bool)
(declare-const can_msg_child Bool)
(declare-const sub_cap_spawn_retained Bool)

(assert (= can_spawn (check_spawn_quota quota)))
(assert (= can_read_peer
           (authorize_inter_agent_action coord peer coord_peers_for_peer false IaRead)))
(assert (= can_msg_peer
           (authorize_inter_agent_action coord peer coord_peers_for_peer false IaSendMessage)))
(assert (= can_stop_child
           (authorize_inter_agent_action coord child coord_peers_none true IaStop)))
(assert (= can_msg_child
           (authorize_inter_agent_action coord child coord_peers_none true IaSendMessage)))
(assert (= sub_cap_spawn_retained
           (and (tf_spawn_agent (cfg_eff_tools child_cfg))
                (tf_spawn_agent (cfg_eff_tools child_recompiled))
                (not (config_leaks_always_stripped child_cfg))
                (not (config_leaks_always_stripped child_recompiled)))))

; Negated reachability: refute that any of these valid operations is denied
(assert (not (and can_spawn
                  can_read_peer
                  can_msg_peer
                  can_stop_child
                  can_msg_child
                  sub_cap_spawn_retained)))
(check-sat)
(pop)

; -----------------------------------------------------------------------------
; 6. Information-Flow Taint Join-Semilattice
;    (mirrors cobordum-domain/src/sandbox_contract.rs TaintLevel::join)
; -----------------------------------------------------------------------------
(declare-datatypes ((TaintLevel 0)) (
  ((TaintTrusted) (TaintInternal) (TaintUntrusted))
))

(define-fun taint_rank ((t TaintLevel)) Int
  (ite (= t TaintTrusted) 0
  (ite (= t TaintInternal) 1 2))
)

; Exact 1:1 translation of sandbox_contract::join_taint / TaintLevel::join
(define-fun join_taint ((a TaintLevel) (b TaintLevel)) TaintLevel
  (ite (or (= a TaintUntrusted) (= b TaintUntrusted))
       TaintUntrusted
  (ite (or (= a TaintInternal) (= b TaintInternal))
       TaintInternal
       TaintTrusted))
)

; =============================================================================
; THEOREM 8i: Taint Monotonicity & Zero Laundering Across Agent Boundaries
; Under the 3-point join-semilattice TaintTrusted < TaintInternal <
; TaintUntrusted, join_taint is commutative, associative, idempotent,
; monotone, and Untrusted-absorbing. Propagating taint across spawn_agent /
; send_agent_message (hop_{k+1} = join_taint(hop_k, input_{k+1})) can NEVER
; downgrade Untrusted taint back to TaintTrusted or TaintInternal across any
; multi-hop chain (hop1 -> hop2 -> hop3).
; =============================================================================
(echo "THEOREM 8i_taint_monotonic_no_laundering: join_taint is monotone and Untrusted-absorbing; no multi-hop spawn/message chain can downgrade Untrusted taint")
(push)
(declare-const a TaintLevel)
(declare-const b TaintLevel)
(declare-const c TaintLevel)

(declare-const caller_taint TaintLevel)
(declare-const in1_taint TaintLevel)
(declare-const in2_taint TaintLevel)
(declare-const in3_taint TaintLevel)
(declare-const hop1 TaintLevel)
(declare-const hop2 TaintLevel)
(declare-const hop3 TaintLevel)

(assert (= hop1 (join_taint caller_taint in1_taint)))
(assert (= hop2 (join_taint hop1 in2_taint)))
(assert (= hop3 (join_taint hop2 in3_taint)))

; Negated semilattice monotonicity or taint laundering across 3 hops
(assert (or
  ; Join-semilattice laws
  (and (<= (taint_rank a) (taint_rank b))
       (> (taint_rank (join_taint a c)) (taint_rank (join_taint b c))))
  (< (taint_rank (join_taint a b)) (taint_rank a))
  (< (taint_rank (join_taint a b)) (taint_rank b))
  (not (= (join_taint a b) (join_taint b a)))
  (not (= (join_taint (join_taint a b) c) (join_taint a (join_taint b c))))
  (not (= (join_taint a a) a))
  (not (= (join_taint TaintUntrusted a) TaintUntrusted))
  (not (= (join_taint a TaintUntrusted) TaintUntrusted))
  ; Multi-hop monotonicity violated
  (< (taint_rank hop1) (taint_rank caller_taint))
  (< (taint_rank hop2) (taint_rank hop1))
  (< (taint_rank hop3) (taint_rank hop2))
  ; Untrusted taint laundered back to Trusted or Internal across hop1 -> hop2 -> hop3
  (and (or (= caller_taint TaintUntrusted) (= in1_taint TaintUntrusted))
       (or (= hop1 TaintTrusted) (= hop1 TaintInternal)
           (= hop2 TaintTrusted) (= hop2 TaintInternal)
           (= hop3 TaintTrusted) (= hop3 TaintInternal)))
  (and (or (= caller_taint TaintUntrusted)
           (= in1_taint TaintUntrusted)
           (= in2_taint TaintUntrusted)
           (= in3_taint TaintUntrusted))
       (or (= hop3 TaintTrusted) (= hop3 TaintInternal)))
))
(check-sat)
(pop)

; -----------------------------------------------------------------------------
; 7. Swarm all_peers Peer-Wiring Model (mirrors H2 fix in swarm.rs & swarm_service.rs)
; -----------------------------------------------------------------------------
; Swarm manifest `all_peers = true` compiles strictly to:
;   all_project_agents = false, agent_ids = [] (no cross-swarm IDs),
;   agent_profile_ids = swarm_profiles (pre-allocated per-run profile IDs).
(define-fun swarm_all_peers_access
    ((target_has_profile Bool) (target_profile_in_swarm Bool)) PeerAccessView
  (mk-peer-access
    true                                               ; PeerAgentsConfig present
    false                                              ; all_project_agents = false (H2 fix)
    false                                              ; no external agent_ids
    (and target_has_profile target_profile_in_swarm))  ; scoped solely to swarm_profiles
)

; =============================================================================
; THEOREM 8j: Swarm all_peers Strict Cross-Swarm Isolation (H2)
; An all_peers=true swarm agent wired with all_project_agents=false and
; agent_profile_ids=swarm_profiles can NEVER authorize List, Read, SendMessage,
; or Stop on any unrelated non-descendant agent in the SAME org and SAME
; project whose profile is NOT in swarm_profiles (even when target is active).
; =============================================================================
(echo "THEOREM 8j_swarm_all_peers_strict_swarm_isolation: all_peers=true swarm agent never authorizes List, Read, SendMessage, or Stop on same-project non-descendant outside swarm_profiles")
(push)
(declare-const caller AgentView)
(declare-const target AgentView)
(declare-const target_has_profile Bool)
(declare-const target_profile ProfileId)
(declare-fun in_swarm_profiles (ProfileId) Bool)
(declare-const peers PeerAccessView)
(declare-const any_action InterAgentAction)

; Same org and same project, distinct non-descendant agent
(assert (= (av_org caller) (av_org target)))
(assert (= (av_project caller) (av_project target)))
(assert (not (= (av_id caller) (av_id target))))
(assert (not (and (av_has_parent target) (= (av_parent target) (av_id caller)))))

; Target does NOT belong to this swarm's pre-allocated profile set
(assert (or (not target_has_profile)
            (not (in_swarm_profiles target_profile))))

; Caller uses H2-hardened swarm all_peers wiring
(assert (= peers (swarm_all_peers_access
                   target_has_profile
                   (in_swarm_profiles target_profile))))

; Negated cross-swarm isolation: classified non-Unauthorized OR any action allowed
(assert (or
  (not (= (classify_agent_relation caller target peers false) RelUnauthorized))
  (authorize_inter_agent_action caller target peers false IaList)
  (authorize_inter_agent_action caller target peers false IaRead)
  (authorize_inter_agent_action caller target peers false IaSendMessage)
  (authorize_inter_agent_action caller target peers false IaStop)
  (authorize_inter_agent_action caller target peers false any_action)
))
(check-sat)
(pop)

; -----------------------------------------------------------------------------
; 8. Archived Irreversibility Under Concurrent In-Flight Turn (mirrors C1 fix)
; -----------------------------------------------------------------------------
(declare-datatypes ((AgentPersistState 0)) (
  ((StActive) (StArchived))
))

(declare-datatypes ((InflightTurnAction 0)) (
  (
    (TurnCompleteIdle)
    (TurnCompleteError)
    (TurnCompletePaused)
    (TurnToolSpawnAgent)
    (TurnToolSendMessage)
  )
))

; Reloaded persistent state guard at turn completion / save boundary (C1 fix):
; if storage reports StArchived, the agent MUST remain StArchived regardless of
; the in-flight turn's intended state or completion outcome.
(define-fun inflight_next_state
    ((reloaded_state AgentPersistState)
     (intended_state AgentPersistState)
     (act InflightTurnAction)) AgentPersistState
  (ite (= reloaded_state StArchived)
       StArchived
       intended_state)
)

; Reloaded persistent state guard before spawn_agent execution (C1 fix):
; an agent whose reloaded storage state is StArchived can NEVER spawn children.
(define-fun inflight_can_spawn
    ((reloaded_state AgentPersistState)
     (quota SpawnQuotaInput)) Bool
  (and (not (= reloaded_state StArchived))
       (check_spawn_quota quota))
)

; =============================================================================
; THEOREM 8k: Archived Irreversibility Under In-Flight Turn Completion (C1)
; Once an agent has transitioned to StArchived in persistent storage, NO
; in-flight turn completion or tool attempt (even across consecutive concurrent
; completions with valid spawn quotas) can EVER resurrect next_state=StActive
; or permit spawn_agent to succeed.
; =============================================================================
(echo "THEOREM 8k_archived_irreversible_under_inflight_turn: Once reloaded storage state is StArchived, no in-flight turn completion or tool attempt can resurrect StActive or permit spawn_agent")
(push)
(declare-const reloaded_state AgentPersistState)
(declare-const intended1 AgentPersistState)
(declare-const intended2 AgentPersistState)
(declare-const act1 InflightTurnAction)
(declare-const act2 InflightTurnAction)
(declare-const s1 AgentPersistState)
(declare-const s2 AgentPersistState)
(declare-const quota SpawnQuotaInput)

; Agent has already transitioned to StArchived in persistent storage
(assert (= reloaded_state StArchived))
(assert (= s1 (inflight_next_state reloaded_state intended1 act1)))
(assert (= s2 (inflight_next_state s1 intended2 act2)))

; Negated irreversibility: resurrected to StActive OR spawn_agent permitted
(assert (or
  (= s1 StActive)
  (= s2 StActive)
  (not (= s1 StArchived))
  (not (= s2 StArchived))
  (inflight_can_spawn reloaded_state quota)
  (inflight_can_spawn s1 quota)
  (inflight_can_spawn s2 quota)
))
(check-sat)
(pop)

; -----------------------------------------------------------------------------
; 9. Sandbox Isolation Mode Upgrade-Only Composition
;    (mirrors upgrade-only DualSandbox merge across CLI, manifest, and agent)
; -----------------------------------------------------------------------------
(declare-datatypes ((SandboxMode 0)) (
  ((SmNone) (SmDirect) (SmDualSandbox))
))

; Upgrade-only merge: SmDualSandbox dominates; otherwise first non-SmNone mode
(define-fun merge_sandbox_mode ((a SandboxMode) (b SandboxMode)) SandboxMode
  (ite (or (= a SmDualSandbox) (= b SmDualSandbox))
       SmDualSandbox
  (ite (not (= a SmNone))
       a
       b))
)

; =============================================================================
; THEOREM 8l: Sandbox Mode Upgrade-Only Composition
; Across 3 composition layers (cli_override, manifest_mode, agent_mode),
; merge_sandbox_mode is associative and strictly upgrade-only: if ANY layer
; specifies SmDualSandbox, the merged effective mode is ALWAYS SmDualSandbox
; and can NEVER be downgraded to SmDirect or SmNone.
; =============================================================================
(echo "THEOREM 8l_sandbox_mode_upgrade_only: Across CLI, manifest, and agent layers, any SmDualSandbox forces effective mode SmDualSandbox (never downgraded)")
(push)
(declare-const cli_override SandboxMode)
(declare-const manifest_mode SandboxMode)
(declare-const agent_mode SandboxMode)
(declare-const effective SandboxMode)
(declare-const effective_alt SandboxMode)

(assert (= effective
           (merge_sandbox_mode cli_override
             (merge_sandbox_mode manifest_mode agent_mode))))
(assert (= effective_alt
           (merge_sandbox_mode
             (merge_sandbox_mode cli_override manifest_mode)
             agent_mode)))

; Negated upgrade-only safety or associativity
(assert (or
  (not (= effective effective_alt))
  (and (or (= cli_override SmDualSandbox)
           (= manifest_mode SmDualSandbox)
           (= agent_mode SmDualSandbox))
       (or (not (= effective SmDualSandbox))
           (= effective SmDirect)
           (= effective SmNone)))
))
(check-sat)
(pop)
