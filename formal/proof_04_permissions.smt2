; =============================================================================
; Proof 04: Cobordum Tool Permission Lattice & Approval Gate
; =============================================================================
; Verifies:
;   (4a) Deny Dominance: Any tool with always_deny (or any always_deny layer in
;        the composed org/project/tool lattice) can never reach Ready or Running
;        regardless of caller or interaction state.
;   (4b) Ask Necessity: Any tool with always_ask can ONLY reach Ready or Running
;        if an agent_interaction of kind `permission` bound to that tool call
;        was resolved with Allow (option index 0).
;   (4c) Caller Uniformity: caller = program (`cobordum-daemon call`) cannot bypass
;        always_deny or always_ask and produces identical outcomes to caller = model.
;   (4d) Lattice Monotonicity: Policy composition is associative, commutative,
;        and monotone (stricter layers can never weaken the effective policy).
; =============================================================================

(set-logic ALL)

; -----------------------------------------------------------------------------
; 1. Permission Lattice & Interaction Types
; -----------------------------------------------------------------------------
(declare-datatypes ((ToolPolicy 0)) (
  ((AlwaysAllow) (AlwaysAsk) (AlwaysDeny))
))

(declare-datatypes ((CallerKind 0)) (
  ((CallerModel) (CallerProgram))
))

(declare-datatypes ((InteractionKind 0)) (
  ((IkPermission) (IkQuestion) (IkAuth))
))

(declare-datatypes ((AgentInteraction 0)) (
  ((mk-interaction
    (ix_exists Bool)
    (ix_tool_call_id Int)
    (ix_kind InteractionKind)
    (ix_resolved Bool)
    (ix_option_index Int)))
))

(declare-datatypes ((ToolExecState 0)) (
  (
    (TsCreated)
    (TsAwaitingApproval)
    (TsReady)
    (TsRunning)
    (TsDenied)
    (TsCompleted)
  )
))

; -----------------------------------------------------------------------------
; 2. Permission Lattice Ordering & Composition (Most Restrictive Wins)
;    AlwaysAllow (0) < AlwaysAsk (1) < AlwaysDeny (2)
; -----------------------------------------------------------------------------
(define-fun policy_rank ((p ToolPolicy)) Int
  (ite (= p AlwaysAllow) 0
  (ite (= p AlwaysAsk) 1 2))
)

(define-fun policy_leq ((p1 ToolPolicy) (p2 ToolPolicy)) Bool
  (<= (policy_rank p1) (policy_rank p2))
)

(define-fun policy_join ((p1 ToolPolicy) (p2 ToolPolicy)) ToolPolicy
  (ite (or (= p1 AlwaysDeny) (= p2 AlwaysDeny)) AlwaysDeny
  (ite (or (= p1 AlwaysAsk) (= p2 AlwaysAsk)) AlwaysAsk
       AlwaysAllow))
)

(define-fun effective_policy ((p_org ToolPolicy) (p_proj ToolPolicy) (p_tool ToolPolicy)) ToolPolicy
  (policy_join p_org (policy_join p_proj p_tool))
)

; -----------------------------------------------------------------------------
; 3. Permission Interaction Predicates & Lifecycle Transition Relation
; -----------------------------------------------------------------------------
; Option index 0 is Allow; any other option index (e.g. 1 = Deny) is non-Allow.
(define-fun permission_approved ((tc_id Int) (ix AgentInteraction)) Bool
  (and (ix_exists ix)
       (= (ix_tool_call_id ix) tc_id)
       (= (ix_kind ix) IkPermission)
       (ix_resolved ix)
       (= (ix_option_index ix) 0))
)

(define-fun permission_rejected ((tc_id Int) (ix AgentInteraction)) Bool
  (and (ix_exists ix)
       (= (ix_tool_call_id ix) tc_id)
       (= (ix_kind ix) IkPermission)
       (ix_resolved ix)
       (not (= (ix_option_index ix) 0)))
)

(define-fun is_ready_or_running ((s ToolExecState)) Bool
  (or (= s TsReady) (= s TsRunning))
)

; Deterministic permission-gated transition function for both CallerModel and CallerProgram
(define-fun permission_step
    ((pol ToolPolicy)
     (caller CallerKind)
     (tc_id Int)
     (ix AgentInteraction)
     (s_before ToolExecState)
     (s_after ToolExecState)) Bool
  (and
    ; Both callers are governed uniformly by the same policy evaluation gate.
    (or (= caller CallerModel) (= caller CallerProgram))
    (or
      ; From Created:
      (and (= s_before TsCreated)
           (= s_after
              (ite (= pol AlwaysDeny) TsDenied
              (ite (= pol AlwaysAllow) TsReady
                   ; AlwaysAsk
                   (ite (permission_approved tc_id ix) TsReady
                   (ite (permission_rejected tc_id ix) TsDenied
                        TsAwaitingApproval))))))

      ; From AwaitingApproval:
      (and (= s_before TsAwaitingApproval)
           (= s_after
              (ite (= pol AlwaysDeny) TsDenied
              (ite (= pol AlwaysAllow) TsReady
                   (ite (permission_approved tc_id ix) TsReady
                   (ite (permission_rejected tc_id ix) TsDenied
                        TsAwaitingApproval))))))

      ; From Ready -> Running (re-validates policy gate at lease claim):
      (and (= s_before TsReady)
           (= s_after
              (ite (= pol AlwaysDeny) TsDenied
              (ite (= pol AlwaysAllow) TsRunning
                   (ite (permission_approved tc_id ix) TsRunning TsDenied)))))

      ; From Running -> Completed:
      (and (= s_before TsRunning)
           (= s_after TsCompleted))

      ; Terminal states are absorbing:
      (and (= s_before TsDenied) (= s_after TsDenied))
      (and (= s_before TsCompleted) (= s_after TsCompleted))
    )
  )
)

; Multi-step reachability (up to 3 steps from TsCreated, covering
; Created -> AwaitingApproval -> Ready -> Running)
(define-fun reachable_within_3
    ((pol ToolPolicy) (caller CallerKind) (tc_id Int) (ix AgentInteraction) (target ToolExecState)) Bool
  (exists ((s1 ToolExecState) (s2 ToolExecState) (s3 ToolExecState))
    (and
      (permission_step pol caller tc_id ix TsCreated s1)
      (permission_step pol caller tc_id ix s1 s2)
      (permission_step pol caller tc_id ix s2 s3)
      (or (= target s1) (= target s2) (= target s3))
    )
  )
)

; =============================================================================
; THEOREM 4a-1: Deny Dominance (Direct Policy)
; Any tool with always_deny can NEVER reach Ready or Running regardless of
; caller or approval interaction state.
; =============================================================================
(echo "THEOREM 4a_deny_dominance_direct: AlwaysDeny tool can never reach Ready or Running regardless of caller or approval")
(push)
(declare-const caller CallerKind)
(declare-const tc_id Int)
(declare-const ix AgentInteraction)
(declare-const target ToolExecState)
(assert (reachable_within_3 AlwaysDeny caller tc_id ix target))
; Negated safety: reaches Ready or Running
(assert (is_ready_or_running target))
(check-sat)
(pop)

; =============================================================================
; THEOREM 4a-2: Deny Dominance Across Composed Lattice Layers
; If ANY policy layer (org, project, or tool) is AlwaysDeny, the composed
; effective policy can NEVER allow the tool to reach Ready or Running.
; =============================================================================
(echo "THEOREM 4a_deny_dominance_lattice: Any AlwaysDeny layer in org/project/tool composition blocks Ready and Running")
(push)
(declare-const p_org ToolPolicy)
(declare-const p_proj ToolPolicy)
(declare-const p_tool ToolPolicy)
(declare-const caller CallerKind)
(declare-const tc_id Int)
(declare-const ix AgentInteraction)
(declare-const target ToolExecState)
(assert (or (= p_org AlwaysDeny) (= p_proj AlwaysDeny) (= p_tool AlwaysDeny)))
(assert (reachable_within_3 (effective_policy p_org p_proj p_tool) caller tc_id ix target))
(assert (is_ready_or_running target))
(check-sat)
(pop)

; =============================================================================
; THEOREM 4b: Ask Necessity
; Any tool with always_ask can ONLY reach Ready or Running if an agent_interaction
; of kind `permission` bound to that tool call was resolved with Allow (index 0).
; =============================================================================
(echo "THEOREM 4b_ask_necessity: AlwaysAsk tool can only reach Ready/Running with resolved permission interaction option 0 (Allow)")
(push)
(declare-const caller CallerKind)
(declare-const tc_id Int)
(declare-const ix AgentInteraction)
(declare-const target ToolExecState)
(assert (reachable_within_3 AlwaysAsk caller tc_id ix target))
(assert (is_ready_or_running target))
; Negated necessity: at least one required approval condition is missing
(assert (or
  (not (ix_exists ix))
  (not (= (ix_tool_call_id ix) tc_id))
  (not (= (ix_kind ix) IkPermission))
  (not (ix_resolved ix))
  (not (= (ix_option_index ix) 0))
))
(check-sat)
(pop)

; =============================================================================
; THEOREM 4c-1: Caller Uniformity (No Program Bypass)
; caller = program (`cobordum-daemon call`) cannot bypass always_deny or always_ask.
; =============================================================================
(echo "THEOREM 4c_caller_program_no_bypass: caller=program (cobordum-daemon call) cannot bypass always_deny or unapproved always_ask")
(push)
(declare-const pol ToolPolicy)
(declare-const tc_id Int)
(declare-const ix AgentInteraction)
(declare-const target ToolExecState)
(assert (reachable_within_3 pol CallerProgram tc_id ix target))
(assert (is_ready_or_running target))
; Negated safety: either AlwaysDeny succeeded OR AlwaysAsk succeeded without valid Allow approval
(assert (or
  (= pol AlwaysDeny)
  (and (= pol AlwaysAsk) (not (permission_approved tc_id ix)))
))
(check-sat)
(pop)

; =============================================================================
; THEOREM 4c-2: Caller Behavioral Equivalence
; For identical (policy, tc_id, interaction, state), CallerModel and
; CallerProgram always transition to the exact same next state.
; =============================================================================
(echo "THEOREM 4c_caller_equivalence: CallerModel and CallerProgram yield identical permission transitions")
(push)
(declare-const pol ToolPolicy)
(declare-const tc_id Int)
(declare-const ix AgentInteraction)
(declare-const s_before ToolExecState)
(declare-const s_model ToolExecState)
(declare-const s_program ToolExecState)
(assert (permission_step pol CallerModel tc_id ix s_before s_model))
(assert (permission_step pol CallerProgram tc_id ix s_before s_program))
; Negated equivalence
(assert (not (= s_model s_program)))
(check-sat)
(pop)

; =============================================================================
; THEOREM 4d: Lattice Monotonicity & Upper-Bound Property
; Joining policies can never reduce restrictiveness: p1 <= join(p1, p2) and
; p2 <= join(p1, p2), and join is commutative and associative.
; =============================================================================
(echo "THEOREM 4d_lattice_monotonicity: Policy join is associative, commutative, and monotonically non-weakening")
(push)
(declare-const p1 ToolPolicy)
(declare-const p2 ToolPolicy)
(declare-const p3 ToolPolicy)
(assert (or
  (not (policy_leq p1 (policy_join p1 p2)))
  (not (policy_leq p2 (policy_join p1 p2)))
  (not (= (policy_join p1 p2) (policy_join p2 p1)))
  (not (= (policy_join (policy_join p1 p2) p3)
          (policy_join p1 (policy_join p2 p3))))
))
(check-sat)
(pop)
