; Storage protocol review. Run with z3 transactions.smt2.
; "current" is e119e3e. "fixed" is the changed checkout. Paths are relative
; to crates/cobordum-*/src. Each check has an expected result in its label.
; Assume serializable access to a shared owner row and atomic SQL rollback.
; Only the stated state transitions and page arithmetic are modeled.
(set-logic QF_LIA)
(define-fun bit ((b Bool)) Int (ite b 1 0))
(define-fun smaller ((a Int) (b Int)) Int (ite (< a b) a b))

; DB18. app/audit_service.rs verify_and_checkpoint, adapters/storage_sql.rs
; audit_tip. Healthy append-only rows, ordered contiguous positive sequence,
; limit 1000, and positive unread count at page start. A healthy page fills
; the entire requested prefix. No assumptions about the signer are involved.
(push)
(declare-const cursor Int)(declare-const upper Int)(declare-const arrivals Int)
(assert (and (<= 0 cursor) (< cursor upper) (>= arrivals 0)))
(define-fun remaining () Int (- upper cursor))
(define-fun read-count () Int (smaller remaining 1000))
(define-fun next-cursor () Int (+ cursor read-count))
(define-fun old-remaining () Int (- (+ upper arrivals) next-cursor))
(define-fun fixed-remaining () Int (- upper next-cursor))
(push)
; An enabled repeatable step that leaves the old ranking function unchanged.
(assert (= read-count 1000))(assert (= arrivals 1000))
(assert (= old-remaining remaining))
(echo "DB18_current_full_page_with_no_net_progress sat")
(check-sat)
(pop)
(push)
(assert (or (<= next-cursor cursor) (> next-cursor upper)
            (>= fixed-remaining remaining) (< fixed-remaining 0)
            (> read-count 1000)))
(echo "DB18_fixed_finite_prefix_fails_to_shrink_or_exceeds_bound unsat")
(check-sat)
(pop)
(push)
(assert (and (> arrivals 1000) (< remaining 1000) (= fixed-remaining 0)))
(echo "DB18_control_new_rows_during_final_short_page sat")
(check-sat)
(pop)
(pop)

; DB19. app/platform_service/cron_maintenance.rs fire_occurrence,
; adapters/storage_sql.rs commit_cron_input. One profile trigger, one new
; occurrence, two competing attempts with arbitrary launch and admission
; failures. Old agent and input inserts could fail independently. New
; trigger CAS is provisional until the database transaction commits.
(push)
(declare-const launch1 Bool)(declare-const room1 Bool)
(declare-const launch2 Bool)(declare-const room2 Bool)
(declare-const t1 Int)(declare-const t2 Int)
(assert (distinct t1 t2))
(define-fun eligible1 () Bool (and launch1 room1))
(define-fun eligible2 () Bool (and launch2 room2))
(define-fun fresh1 () Bool (not (and (< t2 t1) eligible2)))
(define-fun fresh2 () Bool (not (and (< t1 t2) eligible1)))
(define-fun commit1 () Bool (and fresh1 eligible1))
(define-fun commit2 () Bool (and fresh2 eligible2))
(define-fun advances () Int (+ (bit commit1) (bit commit2)))
(define-fun launches () Int (+ (bit (and launch1 commit1)) (bit (and launch2 commit2))))
(define-fun messages () Int (+ (bit (and room1 commit1)) (bit (and room2 commit2))))
(push)
; An old successful agent insert, failed input insert, and trigger update.
(assert (and launch1 (not room1) (> (bit launch1) (bit room1))))
(echo "DB19_current_cron_launch_orphaned_by_failed_admission sat")
(check-sat)
(pop)
(push)
(assert (or (> advances 1) (distinct advances launches)
            (distinct launches messages) (distinct messages (bit (or eligible1 eligible2)))))
(echo "DB19_fixed_duplicate_or_partial_profile_occurrence unsat")
(check-sat)
(pop)
(push)
(assert (and (< t1 t2) launch1 (not room1) commit2 (= messages 1)))
(echo "DB19_control_admission_retry_after_rollback sat")
(check-sat)
(pop)
(pop)

; DB20. adapters/storage_sql.rs cancel_runtime_lock, transactions.rs
; cancel_runtime_lock. A turn's counter and activity are read under the
; same lock as conditional cancellation. The signal carries the returned
; generation. Counters do not reset and each new lease has a different ID.
; A live owner can be running (0), waiting (1), or idle (2).
(push)
(declare-const intended Int)(declare-const active Int)
(declare-const at-write Int)(declare-const at-delivery Int)
(declare-const activity Int)(declare-const live Bool)
(assert (and (<= 0 intended active) (<= 0 activity 2)))
(define-fun eligible () Bool (or (= activity 0) (= activity 1)))
(define-fun marked () Bool (and live eligible (= intended active)))
(define-fun signaled () Bool (and marked (= at-write at-delivery)))
(push)
(assert (and live (< intended active) eligible))
(echo "DB20_current_unconditional_cancel_hits_new_turn sat")
(check-sat)
(pop)
(push)
(assert (or (and marked (or (not live) (< intended active) (= activity 2)))
            (and signaled (distinct at-write at-delivery))))
(echo "DB20_fixed_stale_cancel_or_signal_reaches_another_owner unsat")
(check-sat)
(pop)
(push)
(assert (and signaled (= activity 1)))
(echo "DB20_control_waiting_turn_receives_own_cancel sat")
(check-sat)
(pop)
(push)
(assert (and marked (distinct at-write at-delivery) (not signaled)))
(echo "DB20_control_delayed_signal_suppressed_after_lease_change sat")
(check-sat)
(pop)
(pop)

; DB21. app/platform_service/machine_maintenance.rs finish_machine_deletion.
; Pool machine with known provider identity, pending deletion, idempotent
; provider delete (404 is success), and no unconditional concurrent writer.
; The retention guarantee concerns the local record, not resource recovery
; after an already successful provider deletion.
(push)
(declare-const has-pool Bool)(declare-const creds-ok Bool)
(declare-const success Bool)(declare-const gone Bool)
(declare-const revoked Bool)(declare-const same-row Bool)
(define-fun acknowledged () Bool (and has-pool creds-ok (or success gone)))
(define-fun local-removed () Bool (and acknowledged revoked same-row))
(push)
(assert (and revoked same-row has-pool creds-ok (not success) (not gone)))
(echo "DB21_current_local_delete_survives_provider_failure sat")
(check-sat)
(pop)
(push)
(assert (and local-removed (or (not same-row) (not revoked)
    (not has-pool) (not creds-ok) (and (not success) (not gone)))))
(echo "DB21_fixed_removal_without_acknowledgement_or_exact_row unsat")
(check-sat)
(pop)
(push)
(assert (and gone (not success) local-removed))
(echo "DB21_control_already_deleted_provider_resource sat")
(check-sat)
(pop)
(pop)

; DB22. adapters/storage_sql/transactions.rs replace_if_unchanged.
; Two maintenance candidates read the same online daemon record. A
; concurrent heartbeat changes the payload with no change in state or
; wall-clock timestamp. Versions here denote equality of actual payloads,
; not the presence of a version column. Atomic compare holds a row lock.
(push)
(declare-const read-at Int)(declare-const heartbeat Int)(declare-const expire Int)
(declare-const old-data Int)(declare-const new-data Int)
(assert (and (< read-at expire) (< read-at heartbeat)
             (distinct heartbeat expire) (distinct old-data new-data)))
(define-fun seen-at-expiry () Int (ite (< heartbeat expire) new-data old-data))
(define-fun eligible () Bool (= old-data seen-at-expiry))
(push)
(assert (and (< heartbeat expire) (distinct old-data seen-at-expiry)))
(echo "DB22_current_expiry_upsert_erases_intervening_heartbeat sat")
(check-sat)
(pop)
(push)
(assert (xor eligible (< expire heartbeat)))
(echo "DB22_fixed_expiry_replaces_fresher_data_or_rejects_unchanged_data unsat")
(check-sat)
(pop)
(push)
(assert (and (< expire heartbeat) eligible))
(echo "DB22_control_unchanged_snapshot_can_expire sat")
(check-sat)
(pop)
(pop)

; DB23. adapters/storage_sql.rs claim_prepared_input. One eligible live
; input in the right tenant and one expected agent. Nonempty backlog edit
; or stale pause state can abort after attempting an agent transition.
; SQL transaction drops without commit on any failed precondition.
(push)
(declare-const agent-current Bool)(declare-const input-live Bool)
(declare-const mode-at-read Bool)(declare-const mode-at-claim Bool)
(declare-const earlier-message Bool)(declare-const db-fault Bool)
(define-fun agent-stage () Bool agent-current)
(define-fun input-stage () Bool (and agent-stage input-live (= mode-at-read mode-at-claim) (not earlier-message)))
(define-fun rolled-back () Bool (or db-fault (not input-stage)))
(define-fun running () Bool (and agent-stage (not rolled-back)))
(define-fun consumed () Bool (and input-stage (not rolled-back)))
(push)
; Old execution persisted consumption before marking the agent running.
(assert (and input-live (not agent-current)))
(echo "DB23_current_input_consumed_before_failed_turn_open sat")
(check-sat)
(pop)
(push)
(assert (or (xor running consumed)
            (and consumed (or earlier-message (not agent-current)
                              (distinct mode-at-read mode-at-claim) db-fault))))
(echo "DB23_fixed_partial_or_stale_prepared_claim unsat")
(check-sat)
(pop)
(push)
(assert (and running consumed))
(echo "DB23_control_ready_head_starts_turn sat")
(check-sat)
(pop)
(push)
(assert (and agent-stage input-live (distinct mode-at-read mode-at-claim)
             (not running) (not consumed)))
(echo "DB23_control_edited_mode_preserves_input sat")
(check-sat)
(pop)
(pop)
