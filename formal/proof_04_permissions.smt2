; Proof 04. ToolPermission::evaluate_transition and normalized answers to
; InteractionForm::permission_form. Hold the effective policy and tool ID
; fixed over the lifetime of a call. The layer join is a policy specification.
; Revocation, additional guardrails and persistence are separate checks.
; TsReady is an internal step for built-ins. TsDenied represents Completed
; with a denied outcome, and TsCreated represents AwaitingAuthorization.
(set-logic ALL)
(declare-datatype ToolPolicy ((AlwaysAllow) (AlwaysAsk) (AlwaysDeny)))
(declare-datatype CallerKind ((CallerModel) (CallerProgram)))
(declare-datatype ToolExecState
  ((TsCreated) (TsAwaitingApproval) (TsReady) (TsRunning) (TsDenied) (TsCompleted)))

(define-fun policy_rank ((p ToolPolicy)) Int
  (ite (= p AlwaysAllow) 0 (ite (= p AlwaysAsk) 1 2)))
(define-fun policy_leq ((a ToolPolicy) (b ToolPolicy)) Bool
  (<= (policy_rank a) (policy_rank b)))
(define-fun policy_join ((a ToolPolicy) (b ToolPolicy)) ToolPolicy
  (ite (or (= a AlwaysDeny) (= b AlwaysDeny)) AlwaysDeny
  (ite (or (= a AlwaysAsk) (= b AlwaysAsk)) AlwaysAsk AlwaysAllow)))
(define-fun effective_policy ((org ToolPolicy) (proj ToolPolicy) (tool ToolPolicy)) ToolPolicy
  (policy_join org (policy_join proj tool)))

; A permission form has exactly one single-choice question. Index zero
; allows no text after trimming. Denial at index one permits an explanation.
(declare-datatype Answer ((Invalid) (Allow) (Deny)))
(define-fun normalize ((answers Int) (choices Int) (index Int) (text Bool)) Answer
  (ite (or (distinct answers 1) (distinct choices 1)) Invalid
  (ite (and (= index 0) (not text)) Allow
  (ite (= index 1) Deny Invalid))))
(declare-datatype InteractionKind ((IkPermission) (IkQuestion)))
(declare-datatype AgentInteraction
  ((Absent) (Response (call Int) (kind InteractionKind) (resolved Bool)
                     (answer-count Int) (choice-count Int) (option Int) (has-text Bool))))
(define-fun answer ((id Int) (ix AgentInteraction)) Answer
  (ite (and (distinct ix Absent) (= (call ix) id) (= (kind ix) IkPermission) (resolved ix))
       (normalize (answer-count ix) (choice-count ix) (option ix) (has-text ix))
       Invalid))
(define-fun executable ((s ToolExecState)) Bool (or (= s TsReady) (= s TsRunning)))

; Each step may observe a different interaction. An approval is usable only
; on the waiting transition. Ready -> Running relies on the earlier decision
; and need not observe a new copy of the answer.
(define-fun permission_step
    ((pol ToolPolicy) (caller CallerKind) (id Int) (ix AgentInteraction)
     (s ToolExecState) (next ToolExecState)) Bool
  (and (or (= caller CallerModel) (= caller CallerProgram))
       (= next
          (match s
            ((TsCreated (ite (= pol AlwaysDeny) TsDenied
                        (ite (= pol AlwaysAllow) TsReady TsAwaitingApproval)))
             (TsAwaitingApproval
                (ite (or (= pol AlwaysDeny) (= (answer id ix) Deny)) TsDenied
                (ite (= (answer id ix) Allow) TsReady TsAwaitingApproval)))
             (TsReady (ite (= pol AlwaysDeny) TsDenied TsRunning))
             (TsRunning TsCompleted)
             (TsDenied TsDenied)
             (TsCompleted TsCompleted))))))
; A history bit records whether a matching valid Allow occurred in a waiting
; step. It starts false, is scoped to this call, and cannot be set by an
; answer received while the call is still being created.
(define-fun approved-after
    ((seen Bool) (s ToolExecState) (id Int) (ix AgentInteraction)) Bool
  (or seen (and (= s TsAwaitingApproval) (= (answer id ix) Allow))))
(define-fun safe ((pol ToolPolicy) (s ToolExecState) (seen Bool)) Bool
  (or (not (executable s)) (= pol AlwaysAllow) (and (= pol AlwaysAsk) seen)))

(echo "THEOREM 4a_deny_dominance_direct: AlwaysDeny admits no transition into Ready or Running")
(push)
(declare-const caller CallerKind)
(declare-const id Int)
(declare-const ix AgentInteraction)
(declare-const s ToolExecState)
(declare-const next ToolExecState)
(assert (permission_step AlwaysDeny caller id ix s next))
(assert (executable next))
(check-sat)
(pop)

(echo "THEOREM 4a_deny_dominance_lattice: Any AlwaysDeny layer in org/project/tool composition blocks Ready and Running")
(push)
(declare-const org ToolPolicy)
(declare-const proj ToolPolicy)
(declare-const tool ToolPolicy)
(declare-const caller CallerKind)
(declare-const id Int)
(declare-const ix AgentInteraction)
(declare-const s ToolExecState)
(declare-const next ToolExecState)
(assert (or (= org AlwaysDeny) (= proj AlwaysDeny) (= tool AlwaysDeny)))
(assert (permission_step (effective_policy org proj tool) caller id ix s next))
(assert (executable next))
(check-sat)
(pop)

; Base and step for arbitrary-length waits. Check the raw response fields
; independently of normalize. The concrete path also rules out deny-all
; and proves the answer can arrive later than the initial evaluation.
(echo "THEOREM 4b_ask_necessity: AlwaysAsk needs a matching normalized Allow and permits an approval after waiting")
(push)
(declare-const caller CallerKind)
(declare-const id Int)
(declare-const ix AgentInteraction)
(declare-const s ToolExecState)
(declare-const next ToolExecState)
(declare-const seen Bool)
(assert (safe AlwaysAsk s seen))
(assert (permission_step AlwaysAsk caller id ix s next))
(assert (or
  (not (safe AlwaysAsk TsCreated false))
  (not (safe AlwaysAsk next (approved-after seen s id ix)))
  (and (executable next) (not seen)
       (or (distinct s TsAwaitingApproval) (= ix Absent) (distinct (call ix) id)
           (distinct (kind ix) IkPermission) (not (resolved ix))
           (distinct (answer-count ix) 1) (distinct (choice-count ix) 1)
           (distinct (option ix) 0) (has-text ix)))
  (not (permission_step AlwaysAsk caller id Absent TsCreated TsAwaitingApproval))
  (not (permission_step AlwaysAsk caller id Absent TsAwaitingApproval TsAwaitingApproval))
  (not (permission_step AlwaysAsk caller id (Response id IkPermission true 1 1 0 false)
                        TsAwaitingApproval TsReady))
  (not (permission_step AlwaysAsk caller id (Response id IkPermission true 1 1 1 true)
                        TsAwaitingApproval TsDenied))
  (not (permission_step AlwaysAsk caller id Absent TsReady TsRunning))))
(check-sat)
(pop)

(echo "THEOREM 4c_caller_program_no_bypass: Program calls preserve permission safety for every interaction step")
(push)
(declare-const pol ToolPolicy)
(declare-const id Int)
(declare-const ix AgentInteraction)
(declare-const s ToolExecState)
(declare-const next ToolExecState)
(declare-const seen Bool)
(assert (safe pol s seen))
(assert (permission_step pol CallerProgram id ix s next))
(assert (or (not (safe pol TsCreated false))
            (not (safe pol next (approved-after seen s id ix)))))
(check-sat)
(pop)

(echo "THEOREM 4c_caller_equivalence: CallerModel and CallerProgram yield identical permission transitions")
(push)
(declare-const pol ToolPolicy)
(declare-const id Int)
(declare-const ix AgentInteraction)
(declare-const s ToolExecState)
(declare-const model ToolExecState)
(declare-const program ToolExecState)
(assert (permission_step pol CallerModel id ix s model))
(assert (permission_step pol CallerProgram id ix s program))
(assert (distinct model program))
(check-sat)
(pop)

(echo "THEOREM 4d_lattice_monotonicity: Policy join is associative, commutative and monotone in restrictiveness")
(push)
(declare-const a ToolPolicy)
(declare-const b ToolPolicy)
(declare-const c ToolPolicy)
(assert (or (not (policy_leq a (policy_join a b)))
            (not (policy_leq b (policy_join a b)))
            (distinct (policy_join a b) (policy_join b a))
            (distinct (policy_join (policy_join a b) c) (policy_join a (policy_join b c)))
            (and (policy_leq a b) (not (policy_leq (policy_join a c) (policy_join b c))))))
(check-sat)
(pop)
