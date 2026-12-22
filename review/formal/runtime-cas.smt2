; Runtime interleavings. Source lines refer to the unmodified e119e3e baseline.
; R = crates/cobordum-app/src/agent_runtime_service.rs. P = sibling platform_service.rs.
; S = crates/cobordum-adapters/src/storage_sql.rs. L and I are new R submodules
; turn_lease.rs and interactions.rs. Function names identify replacement branches.
; These are local transition models, not verification of the database or generated binaries.
; Each scope uses one tenant. SQL transactions are assumed atomic, snapshots compare
; all stored fields, distinct state changes do not alias, lock UUIDs are unique.
; Each *_current check requests a baseline counterexample. *_fixed checks the same
; safety condition for the proposed transition, *_control requires useful progress.
(set-logic QF_LIA)

; RT15. Concurrent live config and runtime-field writes. R:1105-1124,6906-6919.
; Two distinct services share storage but not the in-memory project mutex.
; The runtime writer reads, a live-config client commits, then the runtime writer
; commits unconditionally or retries its field merge against the newer snapshot.
; The caller has a nonstale turn number and both snapshots are active.
; Replacement: R update_agent_record + save_agent_preserving_archived; S compare_and_write.
(push)
(declare-const cfg0 Int)
(declare-const cfg1 Int)
(declare-const turn0 Int)
(declare-const turn1 Int)
(declare-const cfg-commit Bool)
(assert (and (>= turn0 0) (> turn1 turn0) (distinct cfg0 cfg1)))
(define-fun live () Int (ite cfg-commit cfg1 cfg0))
(define-fun stale () Bool (distinct cfg0 live))
(define-fun write-config ((cas Bool)) Int (ite (and cas stale) live cfg0))
(define-fun write-turn ((cas Bool)) Int
  (ite (and cas stale) (ite (> turn1 turn0) turn1 turn0) turn1))
(define-fun lost ((cas Bool)) Bool
  (or (distinct (write-config cas) live) (< (write-turn cas) turn1)))
(push)
(assert (lost false))
(echo "RT15_current_lost_config sat")
(check-sat)
(pop)
(push)
(assert (lost true))
(echo "RT15_fixed_lost_config unsat")
(check-sat)
(pop)
(assert (and cfg-commit stale (= (write-config true) cfg1) (= (write-turn true) turn1)))
(echo "RT15_control_live_config_and_progress sat")
(check-sat)
(pop)

; RT16. Opening input consumption and Running publication. R:1917-1952.
; A crash can happen at any completed SQL commit, before the model is invoked.
; Start with a live received input at queue head and idle agent. Old commits
; update only the input, then the agent. Replacement: L claim_turn_input
; calls S claim_prepared_input, with both writes in a single transaction.
; This does not claim that a crash after Running is published replays the input.
(push)
(declare-const commits Int)
(assert (and (>= commits 0) (<= commits 2)))
(define-fun received () Bool (= commits 0))
(define-fun running ((atomic Bool)) Bool (>= commits (ite atomic 1 2)))
(define-fun broken ((atomic Bool)) Bool (= received (running atomic)))
(push)
(assert (broken false))
(echo "RT16_current_input_consumed_agent_idle sat")
(check-sat)
(pop)
; One transaction means only zero or one commit can be observed.
(assert (<= commits 1))
(push)
(assert (broken true))
(echo "RT16_fixed_input_consumed_agent_idle unsat")
(check-sat)
(pop)
(assert (and (not received) (running true)))
(echo "RT16_control_opening_input_committed sat")
(check-sat)
(pop)

; RT17. A delayed cancel after the next turn acquired the lease.
; R:1158-1205, S:1020. Original request targets any current lock and
; publishes no generation. A delayed bus message could also hit a successor.
; Replacements: L request_turn_cancel, handle_cancel_signal_for_lock, execute_turn;
; S request_cancel_runtime_lock_if_turn. Ordinary cancel only (not stop-all).
; The trace has running owners at request and delivery, one lease per turn.
; Distinct turn numbers imply distinct lease ids. Recovered owners with the
; same turn number are allowed to have distinct lease ids.
(push)
(declare-const target-turn Int)
(declare-const request-turn Int)
(declare-const delivery-turn Int)
(declare-const lock-a Int)
(declare-const lock-b Int)
(assert (and (>= target-turn 1) (<= target-turn request-turn) (<= request-turn delivery-turn)))
(assert (=> (distinct request-turn delivery-turn) (distinct lock-a lock-b)))
(define-fun sql-cancel ((fenced Bool)) Bool (or (not fenced) (= request-turn target-turn)))
(define-fun bus-cancel ((fenced Bool)) Bool
  (and (sql-cancel fenced) (or (not fenced) (= lock-a lock-b))))
(define-fun wrong-owner ((fenced Bool)) Bool
  (or (and (> request-turn target-turn) (sql-cancel fenced))
      (and (or (> delivery-turn target-turn) (distinct lock-a lock-b)) (bus-cancel fenced))))
(push)
(assert (and (> request-turn target-turn) (wrong-owner false)))
(echo "RT17_current_cancel_new_turn sat")
(check-sat)
(pop)
(push)
(assert (and (= request-turn target-turn) (distinct lock-a lock-b) (wrong-owner false)))
(echo "RT17_current_delayed_cancel_new_owner sat")
(check-sat)
(pop)
(push)
(assert (wrong-owner true))
(echo "RT17_fixed_cancel_new_owner unsat")
(check-sat)
(pop)
(assert (and (sql-cancel true) (bus-cancel true)))
(echo "RT17_control_cancel_same_owner sat")
(check-sat)
(pop)

; RT18. Two-step opening of a permission or question. R:2476-2479,2684-2688.
; A concurrent observer can see a form whose owning tool is still awaiting
; authorization. Liveness after a worker crash is outside this small property.
; Replacement I persist_open_interaction + S compare_and_write conditionally
; commit the next tool state and new interaction together.
(push)
(declare-const open-phase Int)
(declare-const competing-completion Bool)
(assert (and (<= 0 open-phase) (<= open-phase 2)))
(define-fun form-open ((atomic Bool)) Bool
  (and (> open-phase 0) (or (not atomic) (not competing-completion))))
(define-fun tool-awaits-form ((atomic Bool)) Bool
  (ite atomic (and (> open-phase 0) (not competing-completion)) (= open-phase 2)))
(define-fun bad-open ((atomic Bool)) Bool
  (or (distinct (form-open atomic) (tool-awaits-form atomic))
      (and competing-completion (tool-awaits-form atomic))))
(push)
(assert (and (not competing-completion) (bad-open false)))
(echo "RT18_current_orphan_approval sat")
(check-sat)
(pop)
(assert (<= open-phase 1))
(push)
(assert (bad-open true))
(echo "RT18_fixed_orphan_approval unsat")
(check-sat)
(pop)
(assert (and (form-open true) (tool-awaits-form true)))
(echo "RT18_control_linked_approval sat")
(check-sat)
(pop)

; RT19. Stale running-tool maintenance. P:2780-2804.
; A row was running when scanned. An active lease may be seen at the
; ownership check, or a terminal result may commit before maintenance writes.
; Replacement P maint_reap_program_tool_calls + I interrupt_running_tool,
; finish_tool + S compare_and_write. Assumes no new owner arrives after
; the lease check. This model does not assert atomicity with event delivery.
(push)
(declare-const age-s Int)
(declare-const live-lease Bool)
(declare-const result-won Bool)
(assert (>= age-s 0))
; 0 running, 1 executor result, 2 interruption failure.
(define-fun stored () Int (ite result-won 1 0))
(define-fun reap ((guarded Bool)) Bool
  (and (> age-s 1800) (or (not guarded) (and (not live-lease) (= stored 0)))))
(define-fun final-tool ((guarded Bool)) Int (ite (reap guarded) 2 stored))
(define-fun stale-write ((guarded Bool)) Bool
  (and (or live-lease result-won (<= age-s 1800)) (distinct stored (final-tool guarded))))
(push)
(assert (and (not result-won) live-lease (stale-write false)))
(echo "RT19_current_interrupt_live_tool sat")
(check-sat)
(pop)
(push)
(assert (and result-won (not live-lease) (stale-write false)))
(echo "RT19_current_overwrite_terminal_result sat")
(check-sat)
(pop)
(push)
(assert (stale-write true))
(echo "RT19_fixed_interrupt_live_or_completed_tool unsat")
(check-sat)
(pop)
(assert (= 2 (final-tool true)))
(echo "RT19_control_interrupt_orphan sat")
(check-sat)
(pop)

; RT20. A provider can return executable blocks while claiming an incomplete
; or incompatible stop reason. R:2341-2370,2389-2400,2457-2468.
; ModelOutputStopReason discriminants for this abstraction:
; 0 EndTurn, 1 ToolUse, 2 MaxTokens, 3 Refusal, 4 ContentFilter, 5 Error.
; Assume enabled, authorized calls and no other failing check. Replacement
; R run_agent_turn_body rejects non-ToolUse batches before publishing tools.
(push)
(declare-const reason Int)
(declare-const calls Int)
(assert (and (>= reason 0) (<= reason 5) (>= calls 0) (<= calls 64)))
(define-fun published ((strict Bool)) Int
  (ite (and strict (distinct reason 1)) 0 calls))
(define-fun bad-batch ((strict Bool)) Bool
  (and (or (= reason 0) (>= reason 2)) (> (published strict) 0)))
(push)
(assert (and (= reason 3) (bad-batch false)))
(echo "RT20_current_refused_tool_dispatched sat")
(check-sat)
(pop)
(push)
(assert (bad-batch true))
(echo "RT20_fixed_non_tool_dispatch unsat")
(check-sat)
(pop)
(assert (and (= reason 1) (= 2 (published true))))
(echo "RT20_control_tool_batch sat")
(check-sat)
(pop)
