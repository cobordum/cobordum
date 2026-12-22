; Application-level event publication and export. Closely scoped to
; agent_runtime_service/{outbound_delivery,turn_receipts}.rs. Assume a
; single SQL transaction with rollback on error, isolated destination
; reads as returned by the store, and fresh source IDs. IG09-IG17 cover
; claim and retry after publication. No network liveness is assumed.
(set-logic ALL)

; EO01. IDs use positive equality classes, 0 for absent and negative
; numbers for a destination ID of the wrong kind. The scope tag is
; 0 for project, 1 for profile and 2 for agent.
(define-fun target-valid ((s Int) (a Int) (p Int)) Bool
  (or (and (= s 0) (= a 0) (= p 0))
      (and (= s 1) (= a 0) (> p 0))
      (and (= s 2) (> a 0) (= p 0))))
(define-fun event-matches ((s Int) (a Int) (p Int) (owner Int) (profile-id Int)
                           (on Bool) (listed Bool)) Bool
  (and on listed (target-valid s a p)
       (=> (= s 1) (= p profile-id))
       (=> (= s 2) (= a owner))))
; End of reusable function definitions.

(declare-const org Int)
(declare-const project Int)
(declare-const row-org Int)
(declare-const row-project Int)
(declare-const body-org Int)
(declare-const body-project Int)
(declare-const agent Int)
(declare-const profile Int)
(declare-const scope Int)
(declare-const target-agent Int)
(declare-const target-profile Int)
(declare-const enabled Bool)
(declare-const subscribed Bool)
(assert (and (> agent 0) (>= profile 0)))
(define-fun matches () Bool
  (event-matches scope target-agent target-profile agent profile enabled subscribed))
(define-fun selected () Bool
  (and (= org row-org) (= project row-project) (= org body-org) (= project body-project) matches))
(push)
(assert selected)
(assert (or (distinct org body-org) (distinct project body-project)
            (distinct org row-org) (distinct project row-project)
            (not enabled) (not subscribed) (< target-agent 0) (< target-profile 0)
            (and (= scope 0) (or (distinct target-agent 0) (distinct target-profile 0)))
            (and (= scope 1) (or (= profile 0) (distinct profile target-profile)))
            (and (= scope 2) (distinct agent target-agent))
            (and (> target-profile 0) (> target-agent 0))))
(echo "EO01_job_cannot_escape_row_payload_or_recipient_scope unsat")
(check-sat)
(pop)
(push)
(assert (and selected (= scope 1)))
(echo "EO01_profile_with_matching_member_reachable sat")
(check-sat)
(pop)

; EO02. Crash cuts: source appended, first job staged, remaining jobs
; staged, SQL commit, notification, then immediate delivery. Treat the
; arbitrary first candidate independently from all remaining candidates.
(declare-const cut Int)
(declare-const append-ok Bool)
(declare-const first-ok Bool)
(declare-const other-wanted Bool)
(declare-const others-ok Bool)
(declare-const commit-ok Bool)
(define-fun source-staged () Bool (and (>= cut 1) append-ok))
(define-fun job-staged () Bool (and source-staged (>= cut 2) selected first-ok))
(define-fun batch-ready () Bool
  (and source-staged (or (not selected) job-staged) (>= cut 3)
       (or (not other-wanted) others-ok)))
(define-fun committed () Bool (and batch-ready (>= cut 4) commit-ok))
(define-fun event-visible () Bool (and source-staged committed))
(define-fun job-visible () Bool (and job-staged committed))
(define-fun immediate () Bool (and (>= cut 6) job-visible))
(push)
; Previously, a crash between the event commit and the post-SSE enqueue
; could leave a durable event with no work for maintenance.
(define-fun old-event-visible () Bool (and source-staged commit-ok))
(define-fun old-job-visible () Bool (and old-event-visible selected (>= cut 2) first-ok))
(assert (and old-event-visible selected first-ok (not old-job-visible)))
(echo "EO02_earlier_split_commit_loses_job sat")
(check-sat)
(pop)
(push)
(assert (xor job-visible (and event-visible selected)))
(echo "EO02_committed_events_exactly_match_selected_jobs unsat")
(check-sat)
(pop)
(push)
(assert (and job-staged other-wanted (not others-ok)))
(assert (or event-visible job-visible immediate))
(echo "EO02_later_insert_failure_cannot_publish_partial_batch unsat")
(check-sat)
(pop)
(push)
(assert (and (= cut 4) selected event-visible job-visible (not immediate)))
(echo "EO02_crash_before_notification_keeps_work_for_maintenance sat")
(check-sat)
(pop)

; EO03. The final state is computed from the currently locked row. Another
; writer may replace the configuration before or after this transaction.
; A failed, paused or superseded completion cannot publish a trace.
; lock_runtime_lease reads the exact generation with the agent locked.
; Zero is an absent row. Tokens are fresh, positive equality classes.
; Time is sampled after the lock wait. A live row is held until commit.
(declare-const owner Int)
(declare-const generation Int)
(declare-const expiry Int)
(declare-const now Int)
(declare-const canceled Bool)
(assert (> owner 0))
(define-fun owns ((g Int) (end Int) (clock Int)) Bool
  (and (= g owner) (>= end clock)))
(define-fun active ((g Int) (end Int) (clock Int) (cancel Bool)) Bool
  (and (owns g end clock) (not cancel)))
(define-fun may-publish () Bool (active generation expiry now canceled))
(declare-const live Bool)
(declare-const running Bool)
(declare-const current-turn Int)
(declare-const turn Int)
(declare-const paused Bool)
(declare-const sampled Bool)
(declare-const edit-before Bool)
(declare-const edit-after Bool)
(declare-const starting-config Int)
(declare-const edited-config Int)
(declare-const last-config Int)
(define-fun admitted () Bool (and live running (= current-turn turn)))
(declare-const selection-ok Bool)
(declare-const trace-insert-ok Bool)
(define-fun trace-staged () Bool (and admitted (not paused) selection-ok sampled trace-insert-ok))
(define-fun export-ready () Bool (and selection-ok (or (not sampled) trace-staged)))
(define-fun normal-idle () Bool (and admitted (not paused) export-ready may-publish commit-ok))
(define-fun waiting () Bool (and admitted paused may-publish commit-ok))
(define-fun trace-visible () Bool (and normal-idle trace-staged))
(define-fun locked-config () Int (ite edit-before edited-config starting-config))
; Only runtime fields change. A stale owner cannot replace a live edit.
(define-fun written-config () Int locked-config)
(define-fun after-commit () Int (ite normal-idle written-config locked-config))
(define-fun final-config () Int (ite edit-after last-config after-commit))
(push)
(assert normal-idle)
(assert (or (not live) (not running) paused (xor sampled trace-visible) (distinct turn current-turn)
            (and edit-after (distinct last-config final-config))
            (and edit-before (not edit-after) (distinct edited-config final-config))))
(echo "EO03_completed_trace_requires_current_turn_preserves_live_config unsat")
(check-sat)
(pop)
(push)
(assert (and trace-visible edit-before (not edit-after)
             (distinct starting-config edited-config) (= final-config edited-config)))
(echo "EO03_live_edit_before_idle_publication_reachable sat")
(check-sat)
(pop)

; The only retry is a failure staging an optional trace before any commit.
; The failed write is discarded. A new locked read can have a different
; owner, turn counter or config. A committed interaction response includes
; its mandatory receipt in either transaction. These are successful turn
; publications, excluding any idle reset during failure cleanup.
(declare-const retry-live Bool)
(declare-const retry-running Bool)
(declare-const retry-turn Int)
(declare-const retry-commit-ok Bool)
(declare-const retry-generation Int)
(declare-const retry-expiry Int)
(declare-const retry-now Int)
(declare-const retry-canceled Bool)
(declare-const response-input Bool)
(define-fun retry () Bool (and admitted (not paused) (not export-ready)))
(define-fun fallback-ready () Bool
  (and retry retry-live retry-running (= turn retry-turn) retry-commit-ok))
(define-fun fallback-idle () Bool
  (and fallback-ready (active retry-generation retry-expiry retry-now retry-canceled)))
(define-fun receipt-visible () Bool
  (or (and normal-idle response-input) (and fallback-idle response-input)
      (and waiting response-input)))
(push)
(assert retry)
(assert (or normal-idle trace-visible
            (and fallback-idle (or (not retry-live) (not retry-running) (distinct turn retry-turn)
                                   (and response-input (not receipt-visible))))))
(echo "EO03_fallback_rechecks_owner_and_publishes_required_receipt unsat")
(check-sat)
(pop)
(push)
(assert (and admitted (not paused) export-ready (not commit-ok)))
(assert (or retry fallback-idle))
(echo "EO03_ambiguous_commit_does_not_authorize_another_write unsat")
(check-sat)
(pop)
(push)
(assert (and fallback-idle sampled selection-ok (not trace-insert-ok)
             response-input receipt-visible (not trace-visible)))
(echo "EO03_worker_can_finish_when_optional_trace_insertion_fails sat")
(check-sat)
(pop)

; Same Running row, new runtime lock. Without the generation check the
; old continuation could have published its receipt after losing ownership.
(push)
(assert (and fallback-ready response-input may-publish
             (< expiry retry-now) (> retry-generation 0)
             (distinct owner retry-generation) (>= retry-expiry retry-now)
             (not retry-canceled) (not receipt-visible)))
(echo "EO03_legacy_fallback_would_certify_after_takeover sat")
(check-sat)
(pop)
(push)
(assert (and retry response-input))
(assert (and receipt-visible
             (or (distinct owner retry-generation) (< retry-expiry retry-now) retry-canceled)))
(echo "EO03_retry_rejects_replaced_expired_or_canceled_lease unsat")
(check-sat)
(pop)

; Model-output publication, final publication and failed-turn cleanup are
; separate transactions. Each check quantifies over its own locked snapshot.
; A canceled owner may only close its controls and return the agent to idle.
(define-fun output-write () Bool (and admitted may-publish commit-ok))
(define-fun cleanup-write () Bool (and admitted (owns generation expiry now) commit-ok))
(push)
(assert (or (distinct owner generation) (< expiry now)))
(assert (or output-write cleanup-write normal-idle waiting))
(echo "EO03_missing_replaced_or_expired_owner_cannot_write_or_clear_turn unsat")
(check-sat)
(pop)
(push)
(assert canceled)
(assert (or output-write normal-idle waiting))
(echo "EO03_cancellation_prevents_result_publication unsat")
(check-sat)
(pop)
(push)
(assert (and canceled cleanup-write (= expiry now) (not receipt-visible)))
(echo "EO03_canceled_owner_can_clean_up_at_expiry_boundary sat")
(check-sat)
(pop)
(push)
(assert (or waiting normal-idle fallback-idle))
(assert (or (xor response-input receipt-visible) (and waiting trace-visible)))
(echo "EO03_only_response_inputs_publish_receipts_across_commit_paths unsat")
(check-sat)
(pop)
(push)
(assert (and waiting response-input receipt-visible (not trace-visible)))
(echo "EO03_current_owner_can_publish_paused_receipt sat")
(check-sat)
(pop)

; EO04. Source::key uses fixed destination prefixes and the canonical
; 26-character PublicId token. The stronger check allows arbitrary source
; strings and any 26-character destination. Exclude ephemeral update UUIDs.
(declare-const a String)
(declare-const b String)
(declare-const c String)
(declare-const d String)
(define-fun key ((trace Bool) (dest String) (source String)) String
  (ite trace (str.++ "otd_otx_" dest "_trn_" source)
             (str.++ "whd_whk_" dest "_evt_" source)))
(declare-const x Bool)
(declare-const y Bool)
(push)
(assert (and (= (str.len a) 26) (= (str.len b) 26)))
(assert (and (= (key x a c) (key y b d)) (or (distinct x y) (distinct a b) (distinct c d))))
(echo "EO04_durable_delivery_identity_injective unsat")
(check-sat)
(pop)

(push)
(assert (and x y (= (str.len a) 26) (= (str.len b) 26) (distinct c d)
             (distinct (key x a c) (key y b d))))
(echo "EO04_two_trace_sources_have_distinct_delivery_keys sat")
(check-sat)
(pop)
