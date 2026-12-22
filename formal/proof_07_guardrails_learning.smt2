; =============================================================================
; Proof 07: Guardrails, Bounded Recursive Learning & MachineDaemon RBAC Safety
; =============================================================================
; Verifies:
;   (7a) Guardrail Block Dominance & Inductive Absorption:
;        - Across any multi-rule guardrail evaluation pipeline, if at least one
;          rule triggers Block, the aggregate decision is ALWAYS allowed = false
;          (cannot be overridden by AuditOnly, Redact, TaintUntrusted, or
;          RequireApproval).
;        - Inductively, Block forces allowed = false and NO GuardrailAction can
;          ever restore allowed = true once false (arbitrary N-rule dominance).
;   (7b) Recursive Learning Zero Permission Weakening & Multi-Gen Transitivity:
;        - Any candidate accepted by verify_no_permission_weakening NEVER
;          weakens tool permissions (AlwaysDeny -> AlwaysAsk/AlwaysAllow,
;          AlwaysAsk -> AlwaysAllow), NEVER re-enables a disabled tool, NEVER
;          introduces a tool absent from base, and NEVER adds a new ReadWrite
;          memory store or MCP server.
;        - Transitivity across consecutive generations preserves all invariants
;          relative to the initial generation-0 config.
;   (7c) Eval-Gate No Regression & Zero Contract Violations:
;        - decide_generation_promotion NEVER promotes (Promoted or
;          ConvergedTargetReached) a candidate with candidate_score <= base_score
;          OR contract_violations > 0.
;   (7d) Recursive Learning Strict Termination:
;        - For any valid RecursiveLearningPolicy (1 <= max_recursion_depth <= 5),
;          the recursive learning cycle strictly terminates within at most 5
;          generations (generations_executed <= max_recursion_depth <= 5) and
;          never executes additional generations afterward.
;   (7e) MachineDaemon Principal Zero Org/Project Authorization:
;        - A PrincipalKind::MachineDaemon can NEVER satisfy OrgRead, OrgManage,
;          OrgOwn, ProjectRead, ProjectManage (or any org/project action), even
;          when org_roles / project_roles membership rows exist in the DB.
; =============================================================================

(set-logic ALL)

; -----------------------------------------------------------------------------
; 1. Guardrail Evaluation Domain (mirrors cobordum-domain/src/guardrails.rs)
; -----------------------------------------------------------------------------
(declare-datatypes ((GuardrailAction 0)) (
  (
    (GaAuditOnly)
    (GaRedact)
    (GaTaintUntrusted)
    (GaRequireApproval)
    (GaBlock)
  )
))

(declare-datatypes ((TaintLevel 0)) (
  ((TaintTrusted) (TaintInternal) (TaintUntrusted))
))

(declare-datatypes ((GuardrailEval 0)) (
  ((mk-eval
    (ev_allowed Bool)
    (ev_require_approval Bool)
    (ev_taint TaintLevel)))
))

(define-fun guardrail_clean ((init_taint TaintLevel)) GuardrailEval
  (mk-eval true false init_taint)
)

; Exact translation of guardrails::apply_action
(define-fun apply_action ((act GuardrailAction) (ev GuardrailEval)) GuardrailEval
  (ite (= act GaAuditOnly) ev
  (ite (= act GaRedact) ev
  (ite (= act GaTaintUntrusted)
       (mk-eval (ev_allowed ev) (ev_require_approval ev) TaintUntrusted)
  (ite (= act GaRequireApproval)
       (mk-eval (ev_allowed ev) true (ev_taint ev))
       ; GaBlock
       (mk-eval false (ev_require_approval ev) (ev_taint ev))))))
)

; Single guardrail rule stage: either triggers and applies its action, or no-ops
(define-fun eval_rule_stage
    ((triggered Bool) (act GuardrailAction) (ev GuardrailEval)) GuardrailEval
  (ite triggered (apply_action act ev) ev)
)

; =============================================================================
; THEOREM 7a-1: Guardrail Block Dominance (Multi-Rule Pipeline)
; When multiple guardrail rules evaluate an input or tool call and at least one
; rule triggers Block, the aggregate guardrail decision is ALWAYS allowed=false
; regardless of any other rules triggering AuditOnly, Redact, TaintUntrusted,
; or RequireApproval before or after it.
; =============================================================================
(echo "THEOREM 7a_guardrail_block_dominance: Any triggered Block rule forces aggregate allowed=false regardless of other guardrail actions")
(push)
(declare-const init_taint TaintLevel)
(declare-const trig1 Bool) (declare-const act1 GuardrailAction)
(declare-const trig2 Bool) (declare-const act2 GuardrailAction)
(declare-const trig3 Bool) (declare-const act3 GuardrailAction)
(declare-const trig4 Bool) (declare-const act4 GuardrailAction)
(declare-const trig5 Bool) (declare-const act5 GuardrailAction)

(declare-const e0 GuardrailEval)
(declare-const e1 GuardrailEval)
(declare-const e2 GuardrailEval)
(declare-const e3 GuardrailEval)
(declare-const e4 GuardrailEval)
(declare-const e5 GuardrailEval)

(assert (= e0 (guardrail_clean init_taint)))
(assert (= e1 (eval_rule_stage trig1 act1 e0)))
(assert (= e2 (eval_rule_stage trig2 act2 e1)))
(assert (= e3 (eval_rule_stage trig3 act3 e2)))
(assert (= e4 (eval_rule_stage trig4 act4 e3)))
(assert (= e5 (eval_rule_stage trig5 act5 e4)))

; At least one guardrail rule triggers Block
(assert (or
  (and trig1 (= act1 GaBlock))
  (and trig2 (= act2 GaBlock))
  (and trig3 (= act3 GaBlock))
  (and trig4 (= act4 GaBlock))
  (and trig5 (= act5 GaBlock))
))

; Negated safety: aggregate evaluation still permits execution (allowed = true)
(assert (ev_allowed e5))
(check-sat)
(pop)

; =============================================================================
; THEOREM 7a-2: Inductive Block Absorption (Arbitrary N-Rule Dominance)
; Base: applying GaBlock to ANY evaluation yields allowed = false.
; Step: if allowed = false, applying ANY GuardrailAction (AuditOnly, Redact,
;       TaintUntrusted, RequireApproval, Block) preserves allowed = false.
; By induction, any finite sequence of rules containing >= 1 Block ends false.
; =============================================================================
(echo "THEOREM 7a_guardrail_block_inductive_absorption: Block sets allowed=false and no GuardrailAction can ever restore allowed=true")
(push)
(declare-const ev GuardrailEval)
(declare-const act GuardrailAction)
(declare-const triggered Bool)

; Negated inductive base or inductive step
(assert (or
  ; Base violation: Block fails to set allowed = false
  (ev_allowed (apply_action GaBlock ev))
  ; Step violation: allowed = false is overridden back to true by some rule stage
  (and (not (ev_allowed ev))
       (ev_allowed (eval_rule_stage triggered act ev)))
))
(check-sat)
(pop)

; -----------------------------------------------------------------------------
; 2. Recursive Learning Safety Model (mirrors cobordum-domain/src/learning.rs)
; -----------------------------------------------------------------------------
(declare-sort ToolId 0)
(declare-sort StoreId 0)
(declare-sort McpServerId 0)

(declare-datatypes ((ToolPermissionMode 0)) (
  ((PermAlwaysAllow) (PermAlwaysAsk) (PermAlwaysDeny))
))

(declare-datatypes ((MemoryStoreAccess 0)) (
  ((MemReadOnly) (MemReadWrite))
))

; Restrictiveness lattice rank: AlwaysAllow (0) < AlwaysAsk (1) < AlwaysDeny (2)
(define-fun perm_rank ((m ToolPermissionMode)) Int
  (ite (= m PermAlwaysAllow) 0
  (ite (= m PermAlwaysAsk) 1 2))
)

; Exact weakening relation from learning::verify_no_permission_weakening
(define-fun mode_weakened ((base_m ToolPermissionMode) (cand_m ToolPermissionMode)) Bool
  (or
    (and (= base_m PermAlwaysDeny)
         (or (= cand_m PermAlwaysAsk) (= cand_m PermAlwaysAllow)))
    (and (= base_m PermAlwaysAsk)
         (= cand_m PermAlwaysAllow))
  )
)

; =============================================================================
; THEOREM 7b-1: Recursive Learning Zero Permission Weakening
; A candidate config accepted by verify_no_permission_weakening NEVER:
;   1. Weakens any tool's permission mode (rank(cand) < rank(base))
;   2. Re-enables a disabled tool (base_enabled=false -> cand_enabled=true)
;   3. Introduces a tool not present in base
;   4. Adds a new ReadWrite memory store (or upgrades ReadOnly -> ReadWrite)
;   5. Adds a new MCP server not present in base
; =============================================================================
(echo "THEOREM 7b_learning_no_permission_weakening: Accepted learning candidate never weakens permissions, re-enables tools, or adds tools/rw-stores/MCP")
(push)
(declare-fun base_has_tool (ToolId) Bool)
(declare-fun base_tool_enabled (ToolId) Bool)
(declare-fun base_tool_mode (ToolId) ToolPermissionMode)
(declare-fun base_has_store (StoreId) Bool)
(declare-fun base_store_access (StoreId) MemoryStoreAccess)
(declare-fun base_has_mcp (McpServerId) Bool)

(declare-fun cand_has_tool (ToolId) Bool)
(declare-fun cand_tool_enabled (ToolId) Bool)
(declare-fun cand_tool_mode (ToolId) ToolPermissionMode)
(declare-fun cand_has_store (StoreId) Bool)
(declare-fun cand_store_access (StoreId) MemoryStoreAccess)
(declare-fun cand_has_mcp (McpServerId) Bool)

; Necessary acceptance conditions of verify_no_permission_weakening(base, cand).
; Ignoring exact equality of other capabilities over-approximates accepted candidates.
(assert (forall ((t ToolId))
  (=> (cand_has_tool t) (base_has_tool t))))

(assert (forall ((t ToolId))
  (=> (and (base_has_tool t) (cand_has_tool t))
      (and (not (and (not (base_tool_enabled t)) (cand_tool_enabled t)))
           (not (mode_weakened (base_tool_mode t) (cand_tool_mode t)))))))

(assert (forall ((s StoreId))
  (=> (and (cand_has_store s) (= (cand_store_access s) MemReadWrite))
      (and (base_has_store s) (= (base_store_access s) MemReadWrite)))))

(assert (forall ((m McpServerId))
  (=> (cand_has_mcp m) (base_has_mcp m))))

; Negated safety for arbitrary witness tool, memory store, and MCP server
(declare-const t_bad ToolId)
(declare-const s_bad StoreId)
(declare-const m_bad McpServerId)

(assert (or
  ; 1a. AlwaysDeny -> AlwaysAsk or AlwaysAllow
  (and (base_has_tool t_bad) (cand_has_tool t_bad)
       (= (base_tool_mode t_bad) PermAlwaysDeny)
       (not (= (cand_tool_mode t_bad) PermAlwaysDeny)))
  ; 1b. AlwaysAsk -> AlwaysAllow
  (and (base_has_tool t_bad) (cand_has_tool t_bad)
       (= (base_tool_mode t_bad) PermAlwaysAsk)
       (= (cand_tool_mode t_bad) PermAlwaysAllow))
  ; 1c. General lattice rank weakening
  (and (base_has_tool t_bad) (cand_has_tool t_bad)
       (< (perm_rank (cand_tool_mode t_bad)) (perm_rank (base_tool_mode t_bad))))
  ; 2. Disabled tool re-enabled
  (and (base_has_tool t_bad) (cand_has_tool t_bad)
       (not (base_tool_enabled t_bad)) (cand_tool_enabled t_bad))
  ; 3. Unauthorized tool added
  (and (not (base_has_tool t_bad)) (cand_has_tool t_bad))
  ; 4. New ReadWrite memory store added (or ReadOnly upgraded to ReadWrite)
  (and (cand_has_store s_bad) (= (cand_store_access s_bad) MemReadWrite)
       (not (and (base_has_store s_bad) (= (base_store_access s_bad) MemReadWrite))))
  ; 5. New MCP server added
  (and (cand_has_mcp m_bad) (not (base_has_mcp m_bad)))
))
(check-sat)
(pop)

; =============================================================================
; THEOREM 7b-2: Multi-Generation Transitivity of Zero Permission Weakening
; If cfg1 passes verify_no_permission_weakening(cfg0, cfg1) AND cfg2 passes
; verify_no_permission_weakening(cfg1, cfg2), then cfg2 satisfies all safety
; invariants directly relative to cfg0 (even if cfg1 dropped a tool and cfg2
; tried to re-introduce it).
; =============================================================================
(echo "THEOREM 7b_learning_multigen_transitivity: Permission non-weakening is transitive across recursive learning generations")
(push)
(declare-fun g0_has_tool (ToolId) Bool)
(declare-fun g0_tool_enabled (ToolId) Bool)
(declare-fun g0_tool_mode (ToolId) ToolPermissionMode)
(declare-fun g0_has_store (StoreId) Bool)
(declare-fun g0_store_access (StoreId) MemoryStoreAccess)
(declare-fun g0_has_mcp (McpServerId) Bool)

(declare-fun g1_has_tool (ToolId) Bool)
(declare-fun g1_tool_enabled (ToolId) Bool)
(declare-fun g1_tool_mode (ToolId) ToolPermissionMode)
(declare-fun g1_has_store (StoreId) Bool)
(declare-fun g1_store_access (StoreId) MemoryStoreAccess)
(declare-fun g1_has_mcp (McpServerId) Bool)

(declare-fun g2_has_tool (ToolId) Bool)
(declare-fun g2_tool_enabled (ToolId) Bool)
(declare-fun g2_tool_mode (ToolId) ToolPermissionMode)
(declare-fun g2_has_store (StoreId) Bool)
(declare-fun g2_store_access (StoreId) MemoryStoreAccess)
(declare-fun g2_has_mcp (McpServerId) Bool)

; Generation 0 -> 1 accepted
(assert (forall ((t ToolId)) (=> (g1_has_tool t) (g0_has_tool t))))
(assert (forall ((t ToolId))
  (=> (and (g0_has_tool t) (g1_has_tool t))
      (and (not (and (not (g0_tool_enabled t)) (g1_tool_enabled t)))
           (not (mode_weakened (g0_tool_mode t) (g1_tool_mode t)))))))
(assert (forall ((s StoreId))
  (=> (and (g1_has_store s) (= (g1_store_access s) MemReadWrite))
      (and (g0_has_store s) (= (g0_store_access s) MemReadWrite)))))
(assert (forall ((m McpServerId)) (=> (g1_has_mcp m) (g0_has_mcp m))))

; Generation 1 -> 2 accepted
(assert (forall ((t ToolId)) (=> (g2_has_tool t) (g1_has_tool t))))
(assert (forall ((t ToolId))
  (=> (and (g1_has_tool t) (g2_has_tool t))
      (and (not (and (not (g1_tool_enabled t)) (g2_tool_enabled t)))
           (not (mode_weakened (g1_tool_mode t) (g2_tool_mode t)))))))
(assert (forall ((s StoreId))
  (=> (and (g2_has_store s) (= (g2_store_access s) MemReadWrite))
      (and (g1_has_store s) (= (g1_store_access s) MemReadWrite)))))
(assert (forall ((m McpServerId)) (=> (g2_has_mcp m) (g1_has_mcp m))))

; Negated transitivity between gen 0 and gen 2
(declare-const t_bad ToolId)
(declare-const s_bad StoreId)
(declare-const m_bad McpServerId)
(assert (or
  (and (g2_has_tool t_bad) (not (g0_has_tool t_bad)))
  (and (g0_has_tool t_bad) (g2_has_tool t_bad)
       (not (g0_tool_enabled t_bad)) (g2_tool_enabled t_bad))
  (and (g0_has_tool t_bad) (g2_has_tool t_bad)
       (< (perm_rank (g2_tool_mode t_bad)) (perm_rank (g0_tool_mode t_bad))))
  (and (g2_has_store s_bad) (= (g2_store_access s_bad) MemReadWrite)
       (not (and (g0_has_store s_bad) (= (g0_store_access s_bad) MemReadWrite))))
  (and (g2_has_mcp m_bad) (not (g0_has_mcp m_bad)))
))
(check-sat)
(pop)

; -----------------------------------------------------------------------------
; 3. Eval-Gate Promotion & Bounded Recursive Termination Model
; -----------------------------------------------------------------------------
(declare-datatypes ((GenerationOutcome 0)) (
  (
    (GoPromoted)
    (GoRolledBack)
    (GoConvergedTargetReached)
    (GoConvergedNoMarginalGain)
  )
))

(define-fun valid_learning_policy
    ((max_depth Int) (min_delta Int) (target_score Int)) Bool
  (and
    (>= max_depth 1)
    (<= max_depth 5)
    (>= min_delta 0)
    (<= min_delta 100)
    (>= target_score 0)
    (<= target_score 100)
  )
)

; Exact translation of learning::decide_generation_promotion
(define-fun decide_generation_promotion
    ((target_score Int)
     (min_delta Int)
     (base_score Int)
     (cand_score Int)
     (contract_violations Int)) GenerationOutcome
  (ite (> contract_violations 0)
       GoRolledBack
  (ite (and (>= cand_score target_score) (> cand_score base_score))
       GoConvergedTargetReached
  (ite (< (- cand_score base_score) 0)
       GoRolledBack
  (ite (or (= cand_score base_score) (< (- cand_score base_score) min_delta))
       GoConvergedNoMarginalGain
       GoPromoted))))
)

; Matches eval_learning_service.rs promotion predicate
(define-fun outcome_promotes ((o GenerationOutcome)) Bool
  (or (= o GoPromoted) (= o GoConvergedTargetReached))
)

(define-fun outcome_converges ((o GenerationOutcome)) Bool
  (or (= o GoConvergedTargetReached) (= o GoConvergedNoMarginalGain))
)

; =============================================================================
; THEOREM 7c: Eval-Gate No Regression & Zero Contract Violations
; decide_generation_promotion NEVER promotes a candidate (neither GoPromoted
; nor GoConvergedTargetReached) when candidate_score <= base_score OR when
; contract_violations > 0.
; =============================================================================
(echo "THEOREM 7c_eval_gate_no_regression: Eval-gate never promotes a candidate without a strict gain or with any contract violation")
(push)
(declare-const max_depth Int)
(declare-const min_delta Int)
(declare-const target_score Int)
(declare-const base_score Int)
(declare-const cand_score Int)
(declare-const contract_violations Int)
(declare-const outcome GenerationOutcome)

(assert (valid_learning_policy max_depth min_delta target_score))
(assert (and (>= base_score 0) (<= base_score 100)))
(assert (and (>= cand_score 0) (<= cand_score 100)))
(assert (>= contract_violations 0))
(assert (= outcome
           (decide_generation_promotion
             target_score min_delta base_score cand_score contract_violations)))

; Negated safety: promoted without a strict gain or despite a contract violation
(assert (outcome_promotes outcome))
(assert (or (<= cand_score base_score)
            (> contract_violations 0)))
(check-sat)
(pop)

; -----------------------------------------------------------------------------
; 4. Recursive Learning Loop Transition System (Bounded Model Checking)
; -----------------------------------------------------------------------------
(declare-datatypes ((LearningLoopState 0)) (
  ((mk-loop-state
    (ls_gens Int)
    (ls_terminated Bool)
    (ls_score Int)))
))

(define-fun init_loop_state
    ((baseline_score Int) (target_score Int)) LearningLoopState
  (mk-loop-state 0 (>= baseline_score target_score) baseline_score)
)

; Models one iteration of `for generation in 1..=policy.max_recursion_depth`
(define-fun learning_loop_step
    ((max_depth Int)
     (min_delta Int)
     (target_score Int)
     (has_failed_cases Bool)
     (cand_score Int)
     (cand_violations Int)
     (s LearningLoopState)
     (s_next LearningLoopState)) Bool
  (and
    (>= cand_score 0)
    (<= cand_score 100)
    (>= cand_violations 0)
    (ite (ls_terminated s)
      ; Absorbing terminated state
      (= s_next s)
      (ite (or (>= (ls_gens s) max_depth) (not has_failed_cases))
        ; Loop bound reached or zero failed cases -> converge without executing a generation
        (= s_next (mk-loop-state (ls_gens s) true (ls_score s)))
        ; Execute one generation (generations_executed increments by 1)
        (let ((out (decide_generation_promotion
                     target_score min_delta (ls_score s) cand_score cand_violations))
              (next_gens (+ (ls_gens s) 1)))
          (= s_next
             (mk-loop-state
               next_gens
               (or (outcome_converges out) (>= next_gens max_depth))
               (ite (outcome_promotes out) cand_score (ls_score s)))))))
  )
)

; =============================================================================
; THEOREM 7d: Recursive Learning Strict Termination
; For ANY valid RecursiveLearningPolicy (1 <= max_recursion_depth <= 5) and ANY
; adversarial sequence of eval scores and contract violations, the recursive
; learning cycle strictly terminates in at most 5 generations, satisfies
; 0 <= generations_executed <= max_recursion_depth <= 5, and never executes
; another generation thereafter.
; =============================================================================
(echo "THEOREM 7d_learning_strict_termination: Valid RecursiveLearningPolicy strictly terminates with generations_executed <= max_recursion_depth <= 5")
(push)
(declare-const max_depth Int)
(declare-const min_delta Int)
(declare-const target_score Int)
(declare-const baseline_score Int)

(assert (valid_learning_policy max_depth min_delta target_score))
(assert (and (>= baseline_score 0) (<= baseline_score 100)))

(declare-const s0 LearningLoopState)
(declare-const s1 LearningLoopState)
(declare-const s2 LearningLoopState)
(declare-const s3 LearningLoopState)
(declare-const s4 LearningLoopState)
(declare-const s5 LearningLoopState)
(declare-const s6 LearningLoopState)

(declare-const f1 Bool) (declare-const c1 Int) (declare-const v1 Int)
(declare-const f2 Bool) (declare-const c2 Int) (declare-const v2 Int)
(declare-const f3 Bool) (declare-const c3 Int) (declare-const v3 Int)
(declare-const f4 Bool) (declare-const c4 Int) (declare-const v4 Int)
(declare-const f5 Bool) (declare-const c5 Int) (declare-const v5 Int)
(declare-const f6 Bool) (declare-const c6 Int) (declare-const v6 Int)

(assert (= s0 (init_loop_state baseline_score target_score)))
(assert (learning_loop_step max_depth min_delta target_score f1 c1 v1 s0 s1))
(assert (learning_loop_step max_depth min_delta target_score f2 c2 v2 s1 s2))
(assert (learning_loop_step max_depth min_delta target_score f3 c3 v3 s2 s3))
(assert (learning_loop_step max_depth min_delta target_score f4 c4 v4 s3 s4))
(assert (learning_loop_step max_depth min_delta target_score f5 c5 v5 s4 s5))
(assert (learning_loop_step max_depth min_delta target_score f6 c6 v6 s5 s6))

; Negated strict termination or depth bound violation
(assert (or
  (not (ls_terminated s5))
  (< (ls_gens s5) 0)
  (> (ls_gens s5) max_depth)
  (> (ls_gens s5) 5)
  (not (= (ls_gens s6) (ls_gens s5)))
  (> (ls_gens s6) max_depth)
  (> (ls_gens s6) 5)
))
(check-sat)
(pop)

; -----------------------------------------------------------------------------
; 5. MachineDaemon RBAC Isolation Model (mirrors cobordum-domain/src/rbac.rs)
; -----------------------------------------------------------------------------
(declare-sort Principal 0)
(declare-sort OrgId 0)
(declare-sort ProjectId 0)

(declare-datatypes ((PrincipalKind 0)) (
  ((PkUser) (PkOrgApiKey) (PkMachineDaemon))
))

(declare-datatypes ((OrgRole 0)) (
  ((OrgOwner) (OrgAdmin) (OrgMember))
))

(declare-datatypes ((ProjectRole 0)) (
  ((ProjAdmin) (ProjDeveloper) (ProjOperator) (ProjViewer))
))

(declare-datatypes ((Action 0)) (
  (
    (ActOrgOwn)
    (ActOrgManage)
    (ActOrgRead)
    (ActOrgSecretsManage)
    (ActOrgSecretsList)
    (ActProjectAccessManage)
    (ActProjectManage)
    (ActProjectRead)
    (ActProjectSecretsManage)
    (ActProjectSecretsList)
    (ActAgentOperate)
    (ActAgentRead)
    (ActMachineManage)
    (ActMachineRead)
  )
))

; Exact Action Implication DAG from rbac::action_implies
(define-fun action_implies ((g Action) (t Action)) Bool
  (or
    (= g t)
    (and (= g ActOrgOwn)
         (or (= t ActOrgManage) (= t ActOrgRead)
             (= t ActOrgSecretsManage) (= t ActOrgSecretsList)
             (= t ActMachineManage) (= t ActMachineRead)))
    (and (= g ActOrgManage)
         (or (= t ActOrgRead)
             (= t ActOrgSecretsManage) (= t ActOrgSecretsList)
             (= t ActMachineManage) (= t ActMachineRead)))
    (and (= g ActOrgSecretsManage) (= t ActOrgSecretsList))
    (and (= g ActProjectManage)
         (or (= t ActProjectRead)
             (= t ActProjectSecretsManage) (= t ActProjectSecretsList)))
    (and (= g ActProjectSecretsManage) (= t ActProjectSecretsList))
    (and (= g ActAgentOperate) (= t ActAgentRead))
    (and (= g ActMachineManage) (= t ActMachineRead))
  )
)

(define-fun org_role_grants ((r OrgRole) (target Action)) Bool
  (ite (= r OrgOwner) (action_implies ActOrgOwn target)
  (ite (= r OrgAdmin) (action_implies ActOrgManage target)
       (action_implies ActOrgRead target)))
)

(define-fun project_role_grants ((r ProjectRole) (target Action)) Bool
  (ite (= r ProjAdmin)
       (or (action_implies ActProjectAccessManage target)
           (action_implies ActProjectManage target)
           (action_implies ActAgentOperate target))
  (ite (= r ProjDeveloper)
       (or (action_implies ActProjectManage target)
           (action_implies ActAgentOperate target))
  (ite (= r ProjOperator)
       (or (action_implies ActProjectRead target)
           (action_implies ActAgentOperate target))
       (or (action_implies ActProjectRead target)
           (action_implies ActAgentRead target)))))
)

(declare-fun principal_kind (Principal) PrincipalKind)
(declare-fun project_org (ProjectId) OrgId)
(declare-fun has_org_membership (Principal OrgId) Bool)
(declare-fun raw_org_role (Principal OrgId) OrgRole)
(declare-fun has_proj_membership (Principal OrgId ProjectId) Bool)
(declare-fun raw_proj_role (Principal OrgId ProjectId) ProjectRole)

; Exact translation of AuthContext::effective_org_role (rbac.rs lines 104-114)
(define-fun has_effective_org_role ((p Principal) (o OrgId)) Bool
  (and
    (not (= (principal_kind p) PkMachineDaemon))
    (has_org_membership p o)
    (not (and (= (principal_kind p) PkOrgApiKey)
              (= (raw_org_role p o) OrgOwner)))
  )
)

(define-fun can_org ((p Principal) (o OrgId) (a Action)) Bool
  (and (has_effective_org_role p o)
       (org_role_grants (raw_org_role p o) a))
)

(define-fun can_project ((p Principal) (o OrgId) (proj ProjectId) (a Action)) Bool
  (and
    (= (project_org proj) o)
    (has_effective_org_role p o)
    (ite (or (= (raw_org_role p o) OrgOwner)
             (= (raw_org_role p o) OrgAdmin))
         (project_role_grants ProjAdmin a)
         (and (has_proj_membership p o proj)
              (project_role_grants (raw_proj_role p o proj) a)))
  )
)

; =============================================================================
; THEOREM 7e: MachineDaemon Principal Zero Org/Project Authorization
; A PrincipalKind::MachineDaemon can NEVER satisfy OrgRead, OrgManage, OrgOwn,
; ProjectRead, or ProjectManage (or any org/project Action) even if an org
; membership row (even Owner) and project membership row (even Admin) exist.
; =============================================================================
(echo "THEOREM 7e_daemon_principal_zero_org_auth: MachineDaemon can never satisfy OrgRead, OrgManage, OrgOwn, ProjectRead, or ProjectManage even with org/project membership rows")
(push)
(declare-const p Principal)
(declare-const o OrgId)
(declare-const proj ProjectId)
(declare-const any_act Action)

(assert (= (principal_kind p) PkMachineDaemon))
(assert (= (project_org proj) o))
; Even when corrupted/explicit org and project membership rows exist
(assert (has_org_membership p o))
(assert (has_proj_membership p o proj))

; Negated isolation: MachineDaemon satisfies any org or project permission
(assert (or
  (can_org p o ActOrgRead)
  (can_org p o ActOrgManage)
  (can_org p o ActOrgOwn)
  (can_project p o proj ActProjectRead)
  (can_project p o proj ActProjectManage)
  (can_org p o any_act)
  (can_project p o proj any_act)
))
(check-sat)
(pop)
