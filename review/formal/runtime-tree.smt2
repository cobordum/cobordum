; Source lines are for e119e3e, R = crates/cobordum-app/src/agent_runtime_service.rs,
; D = crates/cobordum-domain/src/execution.rs. The replacement modules T and I are
; agent_runtime_service/agent_tree.rs and interactions.rs. Names identify new branches.
; Local transition proofs assume atomic SQL transactions and read-committed
; visibility after taking the project row lock. They do not model execution of
; Rust or SQL. Each scope has one tenant and a valid acyclic tree. All membership
; changes participate in the project row lock protocol.
(set-logic QF_LIA)

; RT21. The swarm count is read before each child is committed. R:3850-3909,4032.
; Two distinct services use different process-local mutexes. T register_agent,
; check_tree_capacity and lock_tree serialize the count and insertion on the
; same durable project row. One binding capacity can stand for a swarm,
; parent's max_subagents or a single subagent key's max_instances.
; WLOG order contenders by actual commit (or refusal) order.
(push)
(declare-const capacity Int)
(declare-const before Int)
(declare-const overlap Bool)
(assert (and (>= capacity 1) (<= capacity 64) (>= before 0) (<= before capacity)))
(define-fun first-added () Bool (< before capacity))
(define-fun after-first () Int (+ before (ite first-added 1 0)))
(define-fun read-by-second ((lock Bool)) Int
  (ite (and overlap (not lock)) before after-first))
(define-fun second-added ((lock Bool)) Bool (< (read-by-second lock) capacity))
(define-fun final-count ((lock Bool)) Int (+ after-first (ite (second-added lock) 1 0)))
(push)
(assert (> (final-count false) capacity))
(echo "RT21_current_sibling_overshoot sat")
(check-sat)
(pop)
(push)
(assert (> (final-count true) capacity))
(echo "RT21_fixed_sibling_overshoot unsat")
(check-sat)
(pop)
(push)
(assert (and overlap (= before (- capacity 1)) (= (final-count true) capacity)))
(echo "RT21_control_last_slot_filled sat")
(check-sat)
(pop)
(assert (and overlap (= before (- capacity 2)) (= (final-count true) capacity)))
(echo "RT21_control_both_slots_filled sat")
(check-sat)
(pop)

; RT22. Concurrent attachment and archival. R:635-712,6605-6638.
; Both callers start with an active parent and no child. The parent is
; in the archive set. A fresh archive snapshot includes a prior creation.
; A fresh spawn snapshot after archival rejects the inactive parent.
; T archive_subtree_locked and register_agent lock the same project before
; reading membership and lock the parent prior to its state check.
(push)
(declare-const spawn-first Bool)
(declare-const overlap Bool)
(define-fun reads-prior ((lock Bool)) Bool (and overlap (not lock)))
(define-fun child-inserted ((lock Bool)) Bool
  (or spawn-first (reads-prior lock)))
(define-fun child-archived ((lock Bool)) Bool
  (and spawn-first (not (reads-prior lock))))
(define-fun orphan ((lock Bool)) Bool
  (and (child-inserted lock) (not (child-archived lock))))
(push)
(assert (and spawn-first (orphan false)))
(echo "RT22_current_archive_misses_new_child sat")
(check-sat)
(pop)
(push)
(assert (and (not spawn-first) (orphan false)))
(echo "RT22_current_spawn_under_archived_parent sat")
(check-sat)
(pop)
(push)
(assert (orphan true))
(echo "RT22_fixed_archived_parent_live_child unsat")
(check-sat)
(pop)
(assert (and overlap (child-inserted true) (child-archived true)))
(echo "RT22_control_archive_includes_new_child sat")
(check-sat)
(pop)

; RT23. Request includes one nonempty text input. R:581,598-616.
; Rejecting validation before the model should not leave a new agent.
; T register_agent follows content_input validation and commits both inserts.
; A database write failure is modeled as a failed input write on the old
; path and a failed whole transaction on the replacement path.
(push)
(declare-const bytes Int)
(declare-const storage-ok Bool)
(assert (>= bytes 1))
(define-fun valid () Bool (<= bytes 1048576))
(define-fun input-created () Bool (and valid storage-ok))
(define-fun agent-created ((atomic Bool)) Bool
  (ite atomic (and valid storage-ok) true))
(push)
(assert (and (not valid) (agent-created false) (not input-created)))
(echo "RT23_current_orphan_invalid_launch sat")
(check-sat)
(pop)
(push)
(assert (distinct input-created (agent-created true)))
(echo "RT23_fixed_launch_commit_split unsat")
(check-sat)
(pop)
(assert (and (= bytes 1048576) input-created (agent-created true)))
(echo "RT23_control_boundary_launch sat")
(check-sat)
(pop)

; RT24. Model the persisted claim immediately before execution or completion.
; R:1327-1339,1373-1384 sets every claimed form to Running, even questions
; and denied calls. R:2341-2361,2548,2696 dispatches directly authorized
; managed calls without leaving AwaitingAuthorization. D:96-137 specifies
; individual steps, including internal Ready before managed execution.
; Replacement: I advance, authorize_execution, begin_tool_execution,
; prepare_resolved_tool, persist_open_interaction. Assume successful writes,
; enabled tools, and no new cancellation or timeout between the modeled steps.
; State constants: 0 AwaitingAuthorization, 1 AwaitingPermission, 2 Ready,
; 3 Running, 4 Waiting, 5 Completed. Initial form state is 4 or 1.
(push)
(define-fun step ((a Int) (b Int)) Bool
  (or (and (= a 0) (or (= b 1) (= b 2) (= b 5)))
      (and (= a 1) (or (= b 2) (= b 5)))
      (and (= a 2) (or (= b 3) (= b 5)))
      (and (= a 3) (or (= b 4) (= b 5)))
      (and (= a 4) (= b 5))))
(declare-const question Bool)
(declare-const custom Bool)
(declare-const prompted Bool)
(declare-const authorized Bool)
(assert (=> question (and prompted (not custom))))
(define-fun source () Int (ite question 4 (ite prompted 1 0)))
(define-fun must-finish () Bool (or question (not authorized)))
(define-fun managed-execution () Bool (and authorized (not question) (not custom)))
(define-fun first-step () Int (ite must-finish 5 2))
(define-fun baseline () Int (ite prompted 3 (ite (not authorized) 5 (ite custom 2 0))))
(define-fun repaired () Int (ite managed-execution 3 first-step))
(define-fun wrong-claim ((state Int)) Bool
  (or (distinct (= state 3) managed-execution)
      (and must-finish (distinct state 5))
      (and custom authorized (distinct state 2))))
(push)
(assert (and managed-execution (wrong-claim baseline)))
(echo "RT24_current_active_execution_unmarked sat")
(check-sat)
(pop)
(push)
(assert (and prompted (not authorized) (not question) (wrong-claim baseline)))
(echo "RT24_current_denial_marked_running sat")
(check-sat)
(pop)
(push)
(assert (or (wrong-claim repaired)
            (not (step source first-step))
            (and managed-execution (not (step first-step repaired)))))
(echo "RT24_fixed_claim_or_illegal_transition unsat")
(check-sat)
(pop)
(push)
(assert (and prompted authorized (= repaired 3)))
(echo "RT24_control_approved_managed_execution sat")
(check-sat)
(pop)
(assert (and prompted authorized (= repaired 2)))
(echo "RT24_control_approved_custom_ready sat")
(check-sat)
(pop)

; RT25. Provider identity must survive both halves of a replay. R:8359-8363,
; 8386-8395 copies the domain ID to both halves. R build_messages_from_events
; now uses the stored provider ID, indexed by unique durable tool ID, with a
; domain-ID fallback for missing metadata. Two calls and out-of-order results.
; Positive integers denote distinct nonempty IDs and 0 means no provider ID.
(push)
(declare-const domain-a Int)
(declare-const domain-b Int)
(declare-const provider-a Int)
(declare-const provider-b Int)
(declare-const result-id Int)
(assert (and (> domain-a 0) (> domain-b 0) (distinct domain-a domain-b)
             (>= provider-a 0) (>= provider-b 0)
             (or (= result-id domain-a) (= result-id domain-b))))
(define-fun replay-id ((preserve Bool) (domain Int) (provider Int)) Int
  (ite (and preserve (> provider 0)) provider domain))
(define-fun assistant-id ((preserve Bool)) Int
  (ite (= result-id domain-a)
       (replay-id preserve domain-a provider-a)
       (replay-id preserve domain-b provider-b)))
(define-fun provider-id () Int (ite (= result-id domain-b) provider-b provider-a))
(define-fun result-call ((preserve Bool)) Int (replay-id preserve result-id provider-id))
(define-fun lost-identity ((preserve Bool)) Bool
  (or (distinct (assistant-id preserve) (result-call preserve))
      (and (> provider-id 0) (distinct (result-call preserve) provider-id))
      (and (= provider-id 0) (distinct (result-call preserve) result-id))))
(push)
(assert (lost-identity false))
(echo "RT25_current_provider_identity_lost sat")
(check-sat)
(pop)
(push)
(assert (lost-identity true))
(echo "RT25_fixed_provider_identity_lost unsat")
(check-sat)
(pop)
(assert (and (= result-id domain-b) (> provider-b 0) (distinct provider-b domain-b)
             (= (assistant-id true) provider-b) (= (result-call true) provider-b)))
(echo "RT25_control_second_call_replayed_first sat")
(check-sat)
(pop)
