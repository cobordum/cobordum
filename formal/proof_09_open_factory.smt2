; =============================================================================
; Proof 09: Open Factory Spec (OFS v0.2.0) Domain & Runtime Safety Invariants
; =============================================================================
; Mirrors 1:1 Cobordum's pure domain compiler, validators, and runtime
; evaluators in:
;   - crates/cobordum-domain/src/open_factory.rs
;   - crates/cobordum-app/src/open_factory_service.rs
;
; All core validators are defined as shared top-level executable `define-fun`
; specifications and jointly exercised in the non-vacuity proof (9l).
;
; Verifies:
;   (9a) Single Effective Foreman & Root Scope Exclusivity
;   (9b) Blueprint Worker Containment Strict Acyclicity
;   (9c) Blueprint Start Never End & Finite-Hop End Reachability
;   (9d) Blueprint Bounded Transition Termination (default 32, cap 128)
;   (9e) Full Scorer Isolation From Worker Defaults (model, runner, secrets, mcp)
;   (9f) Factory Hooks Non-Removable, Symmetric Deny Dominance & Non-Strict Errors
;   (9g) Human Gate All-3-Branch Necessity (Paused, Skipped, Satisfied)
;   (9h) Webhook Schema Safety & Runtime Auth Enforcement
;   (9i) Scorer Label Pass/Fail Partition & Exact Threshold Verdict
;   (9j) Benchmark Task Bijection & Shorthand/Structured 40-Hex SHA Pinning
;   (9k) Shared Component No Privilege Escalation (settings, repos, hooks, Warp)
;   (9l) Non-Vacuity & Valid Reachability Sanity Check Across ALL Shared Validators
; =============================================================================

(set-logic ALL)

; -----------------------------------------------------------------------------
; 1. Shared Sorts & Core Datatypes
; -----------------------------------------------------------------------------
(declare-sort WorkerId 0)
(declare-sort ScopeId 0)
(declare-sort StageId 0)
(declare-sort RepoId 0)
(declare-sort ModelId 0)
(declare-sort RunnerId 0)
(declare-sort SecretSetId 0)
(declare-sort McpSetId 0)
(declare-sort TaskSlug 0)

(declare-datatypes ((WorkerRole 0)) (
  ((RoleForeman) (RoleTriage) (RoleSpec) (RoleImplement)
   (RoleReview) (RoleVerify) (RoleCustom))
))

; Tri-state FieldOverride matching Rust `FieldOverride<T>`
(declare-datatypes ((ModelOverride 0)) (
  ((MoOmitted) (MoNull) (MoValue (mo_val ModelId)))
))

(declare-datatypes ((RunnerOverride 0)) (
  ((RoOmitted) (RoNull) (RoValue (ro_val RunnerId)))
))

(declare-datatypes ((SecretsOverride 0)) (
  ((SoOmitted) (SoValue (so_val SecretSetId)))
))

(declare-datatypes ((McpOverride 0)) (
  ((McOmitted) (McValue (mc_val McpSetId)))
))

(declare-datatypes ((OptModel 0)) (
  ((NoModel) (SomeModel (om_val ModelId)))
))

(declare-datatypes ((OptRunner 0)) (
  ((NoRunner) (SomeRunner (or_val RunnerId)))
))

(declare-datatypes ((OptSecrets 0)) (
  ((NoSecrets) (SomeSecrets (os_val SecretSetId)))
))

(declare-datatypes ((OptMcp 0)) (
  ((NoMcp) (SomeMcp (omc_val McpSetId)))
))

; -----------------------------------------------------------------------------
; 2. Shared Executable Validator: Foreman & Blueprint Root Exclusivity (9a)
; -----------------------------------------------------------------------------
(define-fun foreman_and_root_valid
    ((foreman_exists Bool)
     (foreman_role WorkerRole)
     (other_exists Bool)
     (other_role WorkerRole)
     (other_is_foreman Bool)
     (root_worker_is_foreman Bool)
     (nested_scope_depth Int)
     (nested_scope_worker_is_foreman Bool)
     (nested_stage_depth Int)
     (nested_stage_worker_is_foreman Bool)) Bool
  (and
    foreman_exists
    (= foreman_role RoleForeman)
    (=> (and other_exists (= other_role RoleForeman)) other_is_foreman)
    root_worker_is_foreman
    (=> (> nested_scope_depth 0) (not nested_scope_worker_is_foreman))
    (=> (> nested_stage_depth 0) (not nested_stage_worker_is_foreman)))
)

; =============================================================================
; THEOREM 9a: Single Effective Foreman & Root Exclusivity
; Any configuration accepted by `foreman_and_root_valid` MUST have an existing
; foreman, zero distinct second foremen, a foreman-driven blueprint root scope,
; and zero nested scopes or nested stages staffed by the root foreman.
; =============================================================================
(echo "THEOREM 9a_single_effective_foreman_and_root_exclusivity: Executable foreman_and_root_valid enforces unique foreman, foreman root scope, and zero foreman nesting")
(push)
(declare-const f_ex Bool)
(declare-const f_role WorkerRole)
(declare-const o_ex Bool)
(declare-const o_role WorkerRole)
(declare-const o_eq_f Bool)
(declare-const root_eq_f Bool)
(declare-const ns_depth Int)
(declare-const ns_eq_f Bool)
(declare-const nst_depth Int)
(declare-const nst_eq_f Bool)

(assert (foreman_and_root_valid
          f_ex f_role o_ex o_role o_eq_f root_eq_f ns_depth ns_eq_f nst_depth nst_eq_f))

(assert (or
  (not f_ex)
  (not (= f_role RoleForeman))
  (and o_ex (= o_role RoleForeman) (not o_eq_f))
  (not root_eq_f)
  (and (> ns_depth 0) ns_eq_f)
  (and (> nst_depth 0) nst_eq_f)
))
(check-sat)
(pop)

; =============================================================================
; THEOREM 9b: Blueprint Worker Containment Strict Acyclicity
; Under Kahn's topological rank postcondition from
; validate_worker_containment_acyclic:
;   contains_worker(u, v) => w_rank(u) < w_rank(v),
; NO self-containment (1-cycle), 2-cycle, 3-cycle, or 4-cycle can exist.
; =============================================================================
(echo "THEOREM 9b_blueprint_worker_containment_acyclic: Kahn topological rank forbids 1-cycle, 2-cycle, 3-cycle, and 4-cycle worker containment across nested blueprint scopes")
(push)
(declare-fun contains_worker (WorkerId WorkerId) Bool)
(declare-fun w_rank (WorkerId) Int)

(assert (forall ((u WorkerId) (v WorkerId))
  (=> (contains_worker u v) (< (w_rank u) (w_rank v)))))

(declare-const a WorkerId)
(declare-const b WorkerId)
(declare-const c WorkerId)
(declare-const d WorkerId)

(assert (or
  (contains_worker a a)
  (and (contains_worker a b) (contains_worker b a))
  (and (contains_worker a b) (contains_worker b c) (contains_worker c a))
  (and (contains_worker a b) (contains_worker b c) (contains_worker c d) (contains_worker d a))
))
(check-sat)
(pop)

; =============================================================================
; THEOREM 9c: Blueprint Start Never Targets End & Finite-Hop End Reachability
; Uses explicit finite shortest-path distance `dist_to_end: StageId -> Int`:
;   - dist_to_end(u) = 0 iff u is end, negative ranks are uncertified
;   - every node u with dist_to_end(u) > 0 MUST have an outgoing edge
;     stage_edge(u, v) with dist_to_end(v) = dist_to_end(u) - 1
;   - start_edge(t) => in_scope(t) /\ t != end_node
;   - BFS witness `entry_witness` satisfies start_edge(entry_witness) /\
;     dist_to_end(entry_witness) >= 1.
; This prevents an edgeless graph from trivially satisfying reachability!
; =============================================================================
(echo "THEOREM 9c_blueprint_start_never_end_and_end_reachable: A certified nonterminal start has a finite path to end")
(push)
(declare-const end_node StageId)
(declare-fun in_scope (StageId) Bool)
(declare-fun start_edge (StageId) Bool)
(declare-fun stage_edge (StageId StageId) Bool)
(declare-fun dist_to_end (StageId) Int)
(declare-const entry_witness StageId)

; Compiler invariants from validate_blueprint_scope
(assert (not (in_scope end_node)))
(assert (forall ((u StageId)) (= (= (dist_to_end u) 0) (= u end_node))))
; start.to targets sibling stages in this scope and NEVER end
(assert (forall ((t StageId))
  (=> (start_edge t) (and (in_scope t) (not (= t end_node))))))
; stage.to targets sibling stages or end
(assert (forall ((u StageId) (v StageId))
  (=> (and (in_scope u) (stage_edge u v))
      (or (in_scope v) (= v end_node)))))
; Strict finite-hop distance soundness: every positive-distance node MUST have a strictly closer successor!
(assert (forall ((u StageId))
  (=> (> (dist_to_end u) 0)
      (exists ((v StageId))
        (and (stage_edge u v)
             (= (dist_to_end v) (- (dist_to_end u) 1)))))))
; BFS witness from start has finite distance >= 1 to end
(assert (start_edge entry_witness))
(assert (>= (dist_to_end entry_witness) 1))

; Reachability means every successor-closed set containing the start
; contains end. Choose a least nonnegative rank in such a set. It exists
; by well-ordering since entry_witness belongs to it. A positive minimum
; contradicts closure, while zero identifies exactly end_node.
(declare-fun closed (StageId) Bool)
(declare-const least StageId)
(assert (closed entry_witness))
(assert (forall ((u StageId) (v StageId))
  (=> (and (closed u) (stage_edge u v)) (closed v))))
(assert (and (closed least) (>= (dist_to_end least) 0)))
(assert (forall ((u StageId))
  (=> (and (closed u) (>= (dist_to_end u) 0))
      (>= (dist_to_end u) (dist_to_end least)))))
(assert (or (start_edge end_node) (not (closed end_node))))
(check-sat)
(pop)

; -----------------------------------------------------------------------------
; 3. Blueprint Transition Budget Domain (mirrors check_blueprint_transition_budget)
; -----------------------------------------------------------------------------
(define-fun DEFAULT_MAX_STAGE_TRANSITIONS () Int 32)
(define-fun MAX_STAGE_TRANSITIONS_CAP () Int 128)

(define-fun int_min ((a Int) (b Int)) Int
  (ite (<= a b) a b)
)

(define-fun effective_transition_cap ((has_cfg Bool) (cfg_max Int)) Int
  (int_min (ite has_cfg cfg_max DEFAULT_MAX_STAGE_TRANSITIONS)
           MAX_STAGE_TRANSITIONS_CAP)
)

(define-fun check_transition_budget
    ((taken Int) (has_cfg Bool) (cfg_max Int)) Bool
  (and
    (>= taken 0)
    (=> has_cfg (>= cfg_max 1))
    (< taken (effective_transition_cap has_cfg cfg_max)))
)

; =============================================================================
; THEOREM 9d: Blueprint Bounded Transition Termination
; check_blueprint_transition_budget strictly enforces default 32 and hard cap
; 128, rejects configured_max <= 0, and guarantees next = taken + 1 <= 128.
; =============================================================================
(echo "THEOREM 9d_blueprint_bounded_transition_termination: Blueprint stage transitions strictly respect default 32, hard cap 128, and reject zero budgets")
(push)
(declare-const taken Int)
(declare-const has_cfg Bool)
(declare-const cfg_max Int)

(assert (>= taken 0))
(assert (check_transition_budget taken has_cfg cfg_max))

(assert (or
  (and has_cfg (<= cfg_max 0))
  (>= taken MAX_STAGE_TRANSITIONS_CAP)
  (and (not has_cfg) (>= taken DEFAULT_MAX_STAGE_TRANSITIONS))
  (and has_cfg (>= taken cfg_max))
  (> (+ taken 1) MAX_STAGE_TRANSITIONS_CAP)
))
(check-sat)
(pop)

; -----------------------------------------------------------------------------
; 4. Full Scorer Isolation Domain (mirrors resolve_scorer with tri-state overrides)
; -----------------------------------------------------------------------------
(define-fun resolve_scorer_model
    ((scorer_model ModelOverride)
     (scorer_defaults_model OptModel)
     (worker_defaults_model OptModel)) OptModel
  (ite (is-MoValue scorer_model)
       (SomeModel (mo_val scorer_model))
       scorer_defaults_model)
)

(define-fun resolve_scorer_runner
    ((scorer_runner RunnerOverride)
     (scorer_defaults_runner OptRunner)
     (worker_defaults_runner OptRunner)) OptRunner
  (ite (is-RoValue scorer_runner)
       (SomeRunner (ro_val scorer_runner))
       scorer_defaults_runner)
)

(define-fun resolve_scorer_secrets
    ((scorer_secrets SecretsOverride)
     (scorer_defaults_secrets OptSecrets)
     (worker_defaults_secrets OptSecrets)) OptSecrets
  (ite (is-SoValue scorer_secrets)
       (SomeSecrets (so_val scorer_secrets))
       scorer_defaults_secrets)
)

(define-fun resolve_scorer_mcp
    ((scorer_mcp McpOverride)
     (scorer_defaults_mcp OptMcp)
     (worker_defaults_mcp OptMcp)) OptMcp
  (ite (is-McValue scorer_mcp)
       (SomeMcp (mc_val scorer_mcp))
       scorer_defaults_mcp)
)

; =============================================================================
; THEOREM 9e: Full Scorer Isolation From Worker Defaults
; Proves strict non-interference across ALL FOUR scorer fields (model, runner,
; secrets, mcpServers) under tri-state FieldOverride (Omitted | Null | Value):
; varying workerDefaults arbitrarily NEVER alters effective scorer settings,
; AND null/omitted fields inherit ONLY from scorerDefaults (never workerDefaults).
; =============================================================================
(echo "THEOREM 9e_scorer_isolation_from_worker_defaults: Scorer model, runner, secrets, and mcpServers never inherit from workerDefaults under tri-state overrides")
(push)
(declare-const sm ModelOverride)
(declare-const sdm OptModel)
(declare-const wdm1 OptModel)
(declare-const wdm2 OptModel)

(declare-const sr RunnerOverride)
(declare-const sdr OptRunner)
(declare-const wdr1 OptRunner)
(declare-const wdr2 OptRunner)

(declare-const ss SecretsOverride)
(declare-const sds OptSecrets)
(declare-const wds1 OptSecrets)
(declare-const wds2 OptSecrets)

(declare-const smc McpOverride)
(declare-const sdmc OptMcp)
(declare-const wdmc1 OptMcp)
(declare-const wdmc2 OptMcp)

(assert (or
  ; Non-interference violated on any of the 4 fields
  (not (= (resolve_scorer_model sm sdm wdm1) (resolve_scorer_model sm sdm wdm2)))
  (not (= (resolve_scorer_runner sr sdr wdr1) (resolve_scorer_runner sr sdr wdr2)))
  (not (= (resolve_scorer_secrets ss sds wds1) (resolve_scorer_secrets ss sds wds2)))
  (not (= (resolve_scorer_mcp smc sdmc wdmc1) (resolve_scorer_mcp smc sdmc wdmc2)))
  ; Omitted or Null with empty scorerDefaults leaks workerDefaults
  (and (not (is-MoValue sm)) (= sdm NoModel) (is-SomeModel wdm1)
       (not (= (resolve_scorer_model sm sdm wdm1) NoModel)))
  (and (not (is-RoValue sr)) (= sdr NoRunner) (is-SomeRunner wdr1)
       (not (= (resolve_scorer_runner sr sdr wdr1) NoRunner)))
  (and (= ss SoOmitted) (= sds NoSecrets) (is-SomeSecrets wds1)
       (not (= (resolve_scorer_secrets ss sds wds1) NoSecrets)))
  (and (= smc McOmitted) (= sdmc NoMcp) (is-SomeMcp wdmc1)
       (not (= (resolve_scorer_mcp smc sdmc wdmc1) NoMcp)))
))
(check-sat)
(pop)

; -----------------------------------------------------------------------------
; 5. Hook Enforcement Engine Domain (mirrors evaluate_effective_hooks)
; -----------------------------------------------------------------------------
(declare-datatypes ((HookFormat 0)) (
  ((FmtCobordum) (FmtCursor) (FmtUnsupported))
))

(declare-datatypes ((HookOnAsk 0)) (
  ((OnAskDeny) (OnAskFailRun))
))

(declare-datatypes ((HookOutcome 0)) (
  ((HkAllow) (HkDeny) (HkAskUnanswered) (HkLoadError) (HkExecError))
))

(declare-datatypes ((HookSpec 0)) (
  ((mk-hook (hk_fmt HookFormat) (hk_strict Bool) (hk_on_ask HookOnAsk)))
))

(define-fun hook_format_supported ((f HookFormat)) Bool
  (or (= f FmtCobordum) (= f FmtCursor))
)

(define-fun single_hook_denies ((h HookSpec) (o HookOutcome)) Bool
  (or (= o HkDeny)
      (= o HkAskUnanswered)
      (and (hk_strict h) (or (= o HkLoadError) (= o HkExecError))))
)

(define-fun single_hook_fails_run ((h HookSpec) (o HookOutcome)) Bool
  (or (and (= o HkAskUnanswered) (= (hk_on_ask h) OnAskFailRun))
      (and (hk_strict h) (= o HkLoadError)))
)

(define-fun eval_hooks_capable
    ((worker_present Bool) (w_hook HookSpec) (f_hook HookSpec)) Bool
  (and (=> worker_present (hook_format_supported (hk_fmt w_hook)))
       (hook_format_supported (hk_fmt f_hook)))
)

(define-fun eval_hooks_allowed
    ((worker_present Bool)
     (w_hook HookSpec) (w_out HookOutcome)
     (f_hook HookSpec) (f_out HookOutcome)) Bool
  (and (eval_hooks_capable worker_present w_hook f_hook)
       (not (and worker_present (single_hook_denies w_hook w_out)))
       (not (single_hook_denies f_hook f_out)))
)

; Capability failure (unsupported format) also fails the run before execution!
(define-fun eval_hooks_fail_run
    ((worker_present Bool)
     (w_hook HookSpec) (w_out HookOutcome)
     (f_hook HookSpec) (f_out HookOutcome)) Bool
  (or (not (eval_hooks_capable worker_present w_hook f_hook))
      (and worker_present (single_hook_fails_run w_hook w_out))
      (single_hook_fails_run f_hook f_out))
)

; =============================================================================
; THEOREM 9f: Factory Hooks Non-Removable, Symmetric Deny Dominance & Errors
; Symmetrically verifies BOTH worker hooks (wp=true) AND factory hooks:
;   1. Unsupported format is NEVER allowed AND ALWAYS fails run even if strict=false.
;   2. Worker clearing `hooks: []` (wp=false) NEVER bypasses a denying Factory hook.
;   3. Allow NEVER overrides Deny in either order.
;   4. Unanswered Ask on worker OR factory hook ALWAYS denies (and fails run on OnAskFailRun).
;   5. Strict LoadError/ExecError on worker OR factory hook ALWAYS denies (LoadError fails run).
;   6. Global safety implication: eval_hooks_fail_run => (not eval_hooks_allowed).
;   7. Non-strict LoadError/ExecError on supported formats does NOT deny or fail run.
; =============================================================================
(echo "THEOREM 9f_factory_hooks_non_removable_and_deny_dominance: Symmetric worker+factory hook safety, capability failure, fail_run=>!allowed, and non-strict diagnostic semantics")
(push)
(declare-const wp Bool)
(declare-const wh HookSpec)
(declare-const wo HookOutcome)
(declare-const fh HookSpec)
(declare-const fo HookOutcome)

(assert (or
  ; 1. Unsupported format allowed or fails to fail_run even when strict=false
  (and (not (hook_format_supported (hk_fmt fh)))
       (not (hk_strict fh))
       (or (eval_hooks_allowed wp wh wo fh fo)
           (not (eval_hooks_fail_run wp wh wo fh fo))))
  (and wp (not (hook_format_supported (hk_fmt wh)))
       (not (hk_strict wh))
       (or (eval_hooks_allowed wp wh wo fh fo)
           (not (eval_hooks_fail_run wp wh wo fh fo))))
  ; 2. Worker clearing hooks (`wp = false`) bypasses denying factory hook
  (and (not wp) (= fo HkDeny) (eval_hooks_allowed wp wh wo fh fo))
  ; 3. Allow overrides Deny in either order
  (and wp (= wo HkDeny) (= fo HkAllow) (eval_hooks_allowed wp wh wo fh fo))
  (and wp (= wo HkAllow) (= fo HkDeny) (eval_hooks_allowed wp wh wo fh fo))
  ; 4. Symmetric unanswered Ask on BOTH worker and factory hooks
  (and (= fo HkAskUnanswered) (eval_hooks_allowed wp wh wo fh fo))
  (and (= fo HkAskUnanswered) (= (hk_on_ask fh) OnAskFailRun)
       (not (eval_hooks_fail_run wp wh wo fh fo)))
  (and wp (= wo HkAskUnanswered) (eval_hooks_allowed wp wh wo fh fo))
  (and wp (= wo HkAskUnanswered) (= (hk_on_ask wh) OnAskFailRun)
       (not (eval_hooks_fail_run wp wh wo fh fo)))
  ; 5. Symmetric strict LoadError / ExecError on BOTH worker and factory hooks
  (and (hk_strict fh) (= fo HkLoadError)
       (or (eval_hooks_allowed wp wh wo fh fo)
           (not (eval_hooks_fail_run wp wh wo fh fo))))
  (and (hk_strict fh) (= fo HkExecError)
       (eval_hooks_allowed wp wh wo fh fo))
  (and wp (hk_strict wh) (= wo HkLoadError)
       (or (eval_hooks_allowed wp wh wo fh fo)
           (not (eval_hooks_fail_run wp wh wo fh fo))))
  (and wp (hk_strict wh) (= wo HkExecError)
       (eval_hooks_allowed wp wh wo fh fo))
  ; 6. Global invariant: fail_run ALWAYS implies not allowed
  (and (eval_hooks_fail_run wp wh wo fh fo)
       (eval_hooks_allowed wp wh wo fh fo))
  ; 7. Non-strict LoadError/ExecError on supported hooks must NOT deny or fail run
  (and (eval_hooks_capable wp wh fh)
       (not (hk_strict wh)) (not (hk_strict fh))
       (or (= wo HkAllow) (= wo HkLoadError) (= wo HkExecError))
       (or (= fo HkAllow) (= fo HkLoadError) (= fo HkExecError))
       (or (not (eval_hooks_allowed wp wh wo fh fo))
           (eval_hooks_fail_run wp wh wo fh fo)))
))
(check-sat)
(pop)

; -----------------------------------------------------------------------------
; 6. Human Gate Pause Domain (mirrors evaluate_blueprint_gate_pause)
; -----------------------------------------------------------------------------
(declare-datatypes ((GateStatus 0)) (
  ((GateSkipped) (GatePaused) (GateSatisfied))
))

(define-fun evaluate_gate_pause
    ((has_when Bool)
     (condition_holds Bool)
     (has_response Bool)
     (response_non_empty Bool)) GateStatus
  (let ((opens (or (not has_when) condition_holds)))
    (ite (not opens)
         GateSkipped
         (ite (and has_response response_non_empty)
              GateSatisfied
              GatePaused)))
)

; =============================================================================
; THEOREM 9g: Human Gate All-3-Branch Necessity
; Proves all 3 branches of `evaluate_gate_pause`:
;   1. Open without non-empty response => GatePaused.
;   2. Conditional with condition_holds=false => GateSkipped (even if has_resp=true).
;   3. Open with non-empty response => GateSatisfied.
; =============================================================================
(echo "THEOREM 9g_human_gate_pause_necessity: evaluate_gate_pause satisfies all 3 exact branches (Paused, Skipped, Satisfied)")
(push)
(declare-const has_when Bool)
(declare-const cond_holds Bool)
(declare-const has_resp Bool)
(declare-const resp_non_empty Bool)
(declare-const status GateStatus)

(assert (= status (evaluate_gate_pause has_when cond_holds has_resp resp_non_empty)))

(assert (or
  ; Branch 1: Gate opens without valid non-empty response => MUST pause
  (and (or (not has_when) cond_holds)
       (or (not has_resp) (not resp_non_empty))
       (not (= status GatePaused)))
  ; Branch 2: Conditional gate whose condition is false => MUST skip (even if response given)
  (and has_when (not cond_holds)
       (not (= status GateSkipped)))
  ; Branch 3: Gate opens with valid non-empty response => MUST be satisfied
  (and (or (not has_when) cond_holds)
       has_resp resp_non_empty
       (not (= status GateSatisfied)))
))
(check-sat)
(pop)

; -----------------------------------------------------------------------------
; 7. Webhook Schema Safety & Runtime Auth Domain
; -----------------------------------------------------------------------------
(declare-datatypes ((WebhookAuthMode 0)) (
  ((WhToken) (WhUrlToken) (WhSignature))
))

(declare-datatypes ((HeaderKind 0)) (
  ((HdrAuthorization)
   (HdrProxyAuthorization)
   (HdrCookie)
   (HdrSetCookie)
   (HdrXApiKey)
   (HdrXAuthToken)
   (HdrXCobordumMachineToken)
   (HdrXCobordumCsrf)
   (HdrXHubSignature)
   (HdrXHubSignature256)
   (HdrXWebhookToken)
   (HdrXWebhookSecret)
   (HdrXAccessToken)
   (HdrXCsrfToken)
   (HdrInvalidSyntax)
   (HdrSafeCustom))
))

(define-fun is_credential_header ((h HeaderKind)) Bool
  (or (= h HdrAuthorization)
      (= h HdrProxyAuthorization)
      (= h HdrCookie)
      (= h HdrSetCookie)
      (= h HdrXApiKey)
      (= h HdrXAuthToken)
      (= h HdrXCobordumMachineToken)
      (= h HdrXCobordumCsrf)
      (= h HdrXHubSignature)
      (= h HdrXHubSignature256)
      (= h HdrXWebhookToken)
      (= h HdrXWebhookSecret)
      (= h HdrXAccessToken)
      (= h HdrXCsrfToken))
)

(define-fun webhook_valid
    ((auth WebhookAuthMode)
     (has_sig_scheme Bool)
     (secret_non_empty Bool)
     (has_delivery_hdr Bool)
     (delivery_hdr HeaderKind)) Bool
  (and
    secret_non_empty
    (= (= auth WhSignature) has_sig_scheme)
    (=> has_delivery_hdr
        (and (not (= delivery_hdr HdrInvalidSyntax))
             (not (is_credential_header delivery_hdr)))))
)

; Runtime inbound webhook authorization decision (mirrors OpenFactoryService)
(define-fun webhook_auth_allows
    ((enabled Bool)
     (auth WebhookAuthMode)
     (secret_resolved Bool)
     (token_matches Bool)
     (sig_scheme_supported Bool)
     (has_raw_body Bool)
     (hmac_matches Bool)) Bool
  (and
    enabled
    secret_resolved
    (ite (= auth WhSignature)
         (and sig_scheme_supported has_raw_body hmac_matches)
         token_matches))
)

; =============================================================================
; THEOREM 9h: Webhook Credential Header, Schema & Runtime Auth Safety
; Verifies BOTH compile-time `webhook_valid` (all 14 credential headers,
; secretName required, signatureScheme coupled with WhSignature) AND runtime
; `webhook_auth_allows` (rejects disabled webhook, missing secret, token
; mismatch, HMAC mismatch, missing raw_body, or unsupported signatureScheme).
; =============================================================================
(echo "THEOREM 9h_webhook_credential_header_and_secret_safety: Webhook schema forbids all 14 credential headers and runtime auth fails closed on disabled/missing-secret/invalid-token/invalid-hmac")
(push)
(declare-const auth WebhookAuthMode)
(declare-const has_sig Bool)
(declare-const sec_ok Bool)
(declare-const has_hdr Bool)
(declare-const hdr HeaderKind)

(declare-const enabled Bool)
(declare-const secret_resolved Bool)
(declare-const token_matches Bool)
(declare-const sig_supported Bool)
(declare-const has_raw_body Bool)
(declare-const hmac_matches Bool)

(assert (or
  ; Schema violations accepted
  (and (webhook_valid auth has_sig sec_ok has_hdr hdr)
       (or (not sec_ok)
           (and (= auth WhSignature) (not has_sig))
           (and (not (= auth WhSignature)) has_sig)
           (and has_hdr (is_credential_header hdr))
           (and has_hdr (= hdr HdrInvalidSyntax))))
  ; Runtime auth violations accepted
  (and (webhook_auth_allows enabled auth secret_resolved token_matches sig_supported has_raw_body hmac_matches)
       (or (not enabled)
           (not secret_resolved)
           (and (not (= auth WhSignature)) (not token_matches))
           (and (= auth WhSignature) (or (not sig_supported) (not has_raw_body) (not hmac_matches)))))
))
(check-sat)
(pop)

; -----------------------------------------------------------------------------
; 8. Scorer Label Pass/Fail Partition Domain (9i)
; -----------------------------------------------------------------------------
(define-fun scorer_partition_valid
    ((passing_score Real) (pass_lbl_score Real) (fail_lbl_score Real)) Bool
  (and
    (>= passing_score 0.0) (<= passing_score 1.0)
    (>= pass_lbl_score 0.0) (<= pass_lbl_score 1.0)
    (>= fail_lbl_score 0.0) (<= fail_lbl_score 1.0)
    (>= pass_lbl_score passing_score)
    (< fail_lbl_score passing_score))
)

(define-fun scorer_verdict_passed ((chosen_score Real) (passing_score Real)) Bool
  (>= chosen_score passing_score)
)

; =============================================================================
; THEOREM 9i: Scorer Label Pass/Fail Partition
; Every valid scorer has pass_lbl_score > fail_lbl_score, passingScore > 0.0,
; and verdict strictly matching `chosen_score >= passing_score`.
; =============================================================================
(echo "THEOREM 9i_scorer_label_pass_fail_partition: Valid scorer labels in [0,1] enforce passingScore > 0 and strictly partition passing vs failing verdicts")
(push)
(declare-const passing_score Real)
(declare-const pass_lbl_score Real)
(declare-const fail_lbl_score Real)
(declare-const chosen_score Real)

(assert (scorer_partition_valid passing_score pass_lbl_score fail_lbl_score))

(assert (or
  (<= pass_lbl_score fail_lbl_score)
  (<= passing_score 0.0)
  (not (scorer_verdict_passed pass_lbl_score passing_score))
  (scorer_verdict_passed fail_lbl_score passing_score)
  (not (scorer_verdict_passed passing_score passing_score))
  (and (= chosen_score pass_lbl_score) (not (scorer_verdict_passed chosen_score passing_score)))
  (and (= chosen_score fail_lbl_score) (scorer_verdict_passed chosen_score passing_score))
))
(check-sat)
(pop)

; -----------------------------------------------------------------------------
; 9. Benchmark Task Bijection & 40-Hex SHA Pinning Domain (9j)
; -----------------------------------------------------------------------------
(declare-datatypes ((RepoRefForm 0)) (
  ((RefShorthand) (RefStructured))
))

(define-fun benchmark_ref_valid
    ((form RepoRefForm) (sha_len Int) (sha_all_hex Bool) (has_forge Bool) (has_owner_repo Bool)) Bool
  (and
    (= sha_len 40)
    sha_all_hex
    has_forge
    has_owner_repo)
)

; =============================================================================
; THEOREM 9j: Benchmark Task Bijection & 40-Hex SHA Pinning
; Both shorthand and structured startingRepoRefs require exact 40-char hex SHA,
; forge, and owner/repo; and suite.tasks <-> tasks/<slug>.yaml is a 1:1 bijection.
; =============================================================================
(echo "THEOREM 9j_benchmark_task_bijection_and_sha_pin: suite.tasks and tasks/<slug>.yaml form a strict 1:1 bijection and shorthand/structured refs require 40-hex SHAs")
(push)
(declare-fun in_suite_tasks (TaskSlug) Bool)
(declare-fun has_task_file (TaskSlug) Bool)
(declare-fun ref_form (TaskSlug) RepoRefForm)
(declare-fun ref_sha_len (TaskSlug) Int)
(declare-fun ref_sha_all_hex (TaskSlug) Bool)
(declare-fun ref_has_forge (TaskSlug) Bool)
(declare-fun ref_has_owner_repo (TaskSlug) Bool)

(assert (forall ((t TaskSlug)) (= (in_suite_tasks t) (has_task_file t))))
(assert (forall ((t TaskSlug))
  (=> (has_task_file t)
      (benchmark_ref_valid (ref_form t) (ref_sha_len t) (ref_sha_all_hex t)
                           (ref_has_forge t) (ref_has_owner_repo t)))))

(declare-const probe TaskSlug)

(assert (or
  (and (in_suite_tasks probe) (not (has_task_file probe)))
  (and (has_task_file probe) (not (in_suite_tasks probe)))
  (and (in_suite_tasks probe) (not (= (ref_sha_len probe) 40)))
  (and (in_suite_tasks probe) (not (ref_sha_all_hex probe)))
  (and (in_suite_tasks probe) (not (ref_has_forge probe)))
  (and (in_suite_tasks probe) (not (ref_has_owner_repo probe)))
))
(check-sat)
(pop)

; -----------------------------------------------------------------------------
; 10. Shared Component No Privilege Escalation Domain (9k)
; -----------------------------------------------------------------------------
(define-fun shared_settings_valid
    ((has_schema_version Bool)
     (has_name Bool)
     (has_repos Bool)
     (has_forges Bool)
     (has_blueprint Bool)) Bool
  (and (not has_schema_version)
       (not has_name)
       (not has_repos)
       (not has_forges)
       (not has_blueprint))
)

(define-fun shared_worker_repo_safe
    ((factory_declares_repo Bool)
     (shared_worker_requests_repo Bool)
     (effective_worker_has_repo Bool)) Bool
  (and
    (=> effective_worker_has_repo factory_declares_repo)
    (=> (and shared_worker_requests_repo (not factory_declares_repo))
        (not effective_worker_has_repo)))
)

(define-fun shared_hooks_safe
    ((factory_hook_present Bool)
     (effective_has_factory_hook Bool)
     (extending_warp_worker Bool)
     (warp_base_hook_inherited Bool)) Bool
  (and
    (=> factory_hook_present effective_has_factory_hook)
    (=> extending_warp_worker (not warp_base_hook_inherited)))
)

; =============================================================================
; THEOREM 9k: Shared Component No Privilege Escalation
; Shared settings reject ALL 5 Factory-identity fields (schemaVersion, name,
; repositories, codeForges, blueprint); shared workers cannot prepare any repo
; absent from the consuming Factory (even when requested); Factory hooks stay
; attached; and Warp-hosted worker extends strips shared base hooks.
; =============================================================================
(echo "THEOREM 9k_shared_component_no_privilege_escalation: Shared settings forbid all 5 Factory-identity fields; shared workers cannot escalate repos, drop Factory hooks, or inherit Warp hooks")
(push)
(declare-const s_ver Bool)
(declare-const s_name Bool)
(declare-const s_repos Bool)
(declare-const s_forges Bool)
(declare-const s_bp Bool)

(declare-const f_decl_r Bool)
(declare-const sw_req_r Bool)
(declare-const eff_has_r Bool)

(declare-const fh_pres Bool)
(declare-const eff_has_fh Bool)
(declare-const ext_warp Bool)
(declare-const warp_hk_inh Bool)

(assert (shared_settings_valid s_ver s_name s_repos s_forges s_bp))
(assert (shared_worker_repo_safe f_decl_r sw_req_r eff_has_r))
(assert (shared_hooks_safe fh_pres eff_has_fh ext_warp warp_hk_inh))

(assert (or
  s_ver
  s_name
  s_repos
  s_forges
  s_bp
  (and eff_has_r (not f_decl_r))
  (and sw_req_r (not f_decl_r) eff_has_r)
  (and fh_pres (not eff_has_fh))
  (and ext_warp warp_hk_inh)
))
(check-sat)
(pop)

; =============================================================================
; THEOREM 9l: Non-Vacuity & Valid Reachability Across ALL Shared Validators
; Certifies by refutation that a concrete valid Open Factory satisfies EVERY
; shared `define-fun` validator (9a, 9d, 9e, 9f, 9g all 3 branches, 9h all 3
; auth modes, 9i, 9j both ref forms, 9k) simultaneously!
; =============================================================================
(echo "THEOREM 9l_ofs_axioms_nontrivial_reachability: Concrete valid Open Factory satisfies all shared validators (9a..9k) across all branches simultaneously")
(push)
(declare-const m_scorer ModelId)
(declare-const m_worker ModelId)
(declare-const r_scorer RunnerId)
(declare-const r_worker RunnerId)
(declare-const sec_scorer SecretSetId)
(declare-const sec_worker SecretSetId)
(declare-const mcp_scorer McpSetId)
(declare-const mcp_worker McpSetId)
(assert (not (= m_scorer m_worker)))
(assert (not (= r_scorer r_worker)))
(assert (not (= sec_scorer sec_worker)))
(assert (not (= mcp_scorer mcp_worker)))

(assert (not (and
  ; 9a: unique foreman + foreman root + nested depth=1 non-foreman
  (foreman_and_root_valid true RoleForeman true RoleImplement false true 1 false 1 false)
  ; 9d: transition budget step 0 default 32 and configured 64
  (check_transition_budget 0 false 0)
  (check_transition_budget 31 true 64)
  ; 9e: full scorer isolation across all 4 fields
  (= (resolve_scorer_model MoNull (SomeModel m_scorer) (SomeModel m_worker)) (SomeModel m_scorer))
  (= (resolve_scorer_runner RoNull (SomeRunner r_scorer) (SomeRunner r_worker)) (SomeRunner r_scorer))
  (= (resolve_scorer_secrets SoOmitted (SomeSecrets sec_scorer) (SomeSecrets sec_worker)) (SomeSecrets sec_scorer))
  (= (resolve_scorer_mcp McOmitted (SomeMcp mcp_scorer) (SomeMcp mcp_worker)) (SomeMcp mcp_scorer))
  ; 9f: supported hooks returning Allow (and non-strict LoadError) -> allowed & !fail_run
  (eval_hooks_allowed true (mk-hook FmtCursor false OnAskDeny) HkLoadError (mk-hook FmtCobordum true OnAskFailRun) HkAllow)
  (not (eval_hooks_fail_run true (mk-hook FmtCursor false OnAskDeny) HkLoadError (mk-hook FmtCobordum true OnAskFailRun) HkAllow))
  ; 9g: all 3 gate branches reachable (Paused, Skipped, Satisfied)
  (= (evaluate_gate_pause false false false false) GatePaused)
  (= (evaluate_gate_pause true false true true) GateSkipped)
  (= (evaluate_gate_pause true true true true) GateSatisfied)
  ; 9h: all 3 webhook auth modes valid & runtime-authorized
  (webhook_valid WhToken false true true HdrSafeCustom)
  (webhook_valid WhUrlToken false true false HdrSafeCustom)
  (webhook_valid WhSignature true true true HdrSafeCustom)
  (webhook_auth_allows true WhToken true true false false false)
  (webhook_auth_allows true WhUrlToken true true false false false)
  (webhook_auth_allows true WhSignature true false true true true)
  ; 9i: valid scorer partition + exact passing verdict
  (scorer_partition_valid 0.7 1.0 0.0)
  (scorer_verdict_passed 0.7 0.7)
  ; 9j: both shorthand and structured 40-hex benchmark refs valid
  (benchmark_ref_valid RefShorthand 40 true true true)
  (benchmark_ref_valid RefStructured 40 true true true)
  ; 9k: valid shared settings, repo containment, factory hooks & Warp strip
  (shared_settings_valid false false false false false)
  (shared_worker_repo_safe true true true)
  (shared_hooks_safe true true true false)
)))
(check-sat)
(pop)
