; Storage and execution review of e119e3e. Run with z3 storage.smt2.
; Each label ends in the expected result. The current model describes a reachable
; interleaving or omission. The fixed model describes a proposed protocol under
; the same workload. Its exclusions only hold under the listed assumptions.
; All ranks represent whole database operations in linearization order. Ignore
; integer overflow and arbitrary database faults except where explicitly modeled.
; Source paths are relative to crates/cobordum-*/src.
(set-logic QF_LIA)
(define-fun bit ((b Bool)) Int (ite b 1 0))

; DB01  Two independent Application instances resolve one pending approval.
; app/agent_runtime_service.rs:1274-1344,1361-1392,6305-6358
; adapters/storage_sql.rs:400-410,429-439
; Each instance can use its own mutex. Both read an open interaction (ir)
; before either writes resolved (iw). Both permit the same harmless tool.
; Each rereads the tool state (tr) before its attempted claim (tw). Earlier
; writes to Running or Completed make later *reads* observe an ineligible row.
; Proposed change commits both states together, rechecking Open and eligible
; inside the transaction. Only the successful committer may dispatch.
(push)
(declare-const ir1 Int) (declare-const iw1 Int)
(declare-const ir2 Int) (declare-const iw2 Int)
(declare-const tr1 Int) (declare-const tw1 Int)
(declare-const tr2 Int) (declare-const tw2 Int)
(assert (distinct ir1 ir2 iw1 iw2 tr1 tr2 tw1 tw2))
(assert (< ir1 iw1 tr1 tw1))
(assert (< ir2 iw2 tr2 tw2))
(assert (and (< ir1 iw2) (< ir2 iw1)))
(define-fun current-claims () Int
  (+ (bit (< tr1 tw2)) (bit (< tr2 tw1))))
; With an atomic claim at tw, the earliest commit changes state. The second
; observes changed state at the point of mutation even if its read was stale.
(define-fun claimable ((commit Int) (other Int)) Bool
  (= 0 (ite (< other commit) 1 0)))
(define-fun fixed-claims () Int
  (+ (bit (claimable tw1 tw2)) (bit (claimable tw2 tw1))))
(push)
(assert (> current-claims 1))
(echo "DB01_current_duplicate_tool_dispatch sat")
(check-sat)
(pop)
(push)
(assert (or (> fixed-claims 1) (= fixed-claims 0)))
(echo "DB01_fixed_claim_count_differs_from_one unsat")
(check-sat)
(pop)
(push)
(assert (and (< tr1 tw2) (< tr2 tw1) (= fixed-claims 1)))
(echo "DB01_control_overlapping_reads_one_winner sat")
(check-sat)
(pop)
(pop)

; DB02  SELECT MAX(sequence)+1 is separate from the event INSERT.
; adapters/storage_sql.rs:147-155,229-237,734-777,863-881
; app/agent_runtime_service.rs:1167-1195,1536-1564,6409-6417
; Consider two cancellations against one agent. No third writer, retry or
; concurrent deletion. A read after the other insert sees the increment.
; A uniqueness conflict means the *operation* fails. SQL still enforces the PK.
; The proposed transaction serializes allocation and insertion per agent.
(push)
(declare-const tip Int) (assert (>= tip 0))
(declare-const r1 Int) (declare-const w1 Int)
(declare-const r2 Int) (declare-const w2 Int)
(assert (and (< r1 w1) (< r2 w2) (distinct r1 r2 w1 w2)))
(define-fun alloc ((at Int) (other-write Int)) Int
  (+ tip 1 (bit (< other-write at))))
(define-fun seq1 () Int (alloc r1 w2))
(define-fun seq2 () Int (alloc r2 w1))
(define-fun fixed-seq1 () Int (alloc w1 w2))
(define-fun fixed-seq2 () Int (alloc w2 w1))
(push)
(assert (= seq1 seq2))
(echo "DB02_current_event_pk_collision sat")
(check-sat)
(pop)
(push)
(assert (not (or (and (= fixed-seq1 (+ tip 1)) (= fixed-seq2 (+ tip 2)))
                 (and (= fixed-seq2 (+ tip 1)) (= fixed-seq1 (+ tip 2))))))
(echo "DB02_fixed_gap_or_collision unsat")
(check-sat)
(pop)
(push)
(assert (and (< r1 w2) (< r2 w1) (distinct fixed-seq1 fixed-seq2)))
(echo "DB02_control_two_overlapping_requests_both_commit sat")
(check-sat)
(pop)
(pop)

; DB03  Repeated maintenance on a stable, healthy audit ledger.
; app/audit_service.rs:110-153, app/platform_service.rs:1902-1914,1954-1957
; adapters/storage_sql.rs:1587-1626
; Leader retained. All earlier tasks succeed. 0 denotes no checkpoint. Every
; saved checkpoint matches the corresponding entry. A positive tip which is
; already saved produces a database conflict. No concurrent checkpoint writer.
; The proposed variant reuses an already verified matching checkpoint. A caller
; racing a concurrent writer should reread and verify the winning row.
(push)
(declare-const tip Int) (declare-const prior Int)
(assert (and (>= prior 0) (>= tip prior)))
(define-fun writes ((cp Int) (reuse Bool)) Bool
  (and (> tip 0) (or (not reuse) (not (= cp tip)))))
(define-fun succeeds ((cp Int) (reuse Bool)) Bool
  (or (not (writes cp reuse)) (< cp tip)))
(define-fun next-cp ((cp Int) (reuse Bool)) Int
  (ite (and (writes cp reuse) (succeeds cp reuse)) tip cp))
(define-fun three-ticks ((reuse Bool)) Bool
  (let ((c1 (next-cp prior reuse)))
    (let ((c2 (next-cp c1 reuse)))
      (and (succeeds prior reuse) (succeeds c1 reuse) (succeeds c2 reuse)))))
(push)
(assert (and (> tip prior) (succeeds prior false)
             (not (succeeds (next-cp prior false) false))
             (not (succeeds (next-cp (next-cp prior false) false) false))))
(echo "DB03_current_second_and_third_ticks_abort_before_schedules sat")
(check-sat)
(pop)
(push)
(assert (or (not (three-ticks true)) (not (= (next-cp prior true) tip))
            (writes (next-cp prior true) true)))
(echo "DB03_fixed_failed_tick_stale_tip_or_rewrite unsat")
(check-sat)
(pop)
(push)
(assert (and (= prior 0) (= tip 1) (writes prior true)
             (not (writes (next-cp prior true) true)) (three-ticks true)))
(echo "DB03_control_first_tick_creates_following_ticks_reuse sat")
(check-sat)
(pop)
(pop)

; DB04  Selection of due messages from the global scheduled queue.
; adapters/storage_sql.rs:648-689, app/platform_service.rs:2376-2415
; domain/execution.rs:9, app/agent_runtime_service.rs:5079-5135
; At a tick, earlier future rows precede the due rows in creation order.
; Assume successful promotions, a stable sort of due rows, no new arrivals
; and no deadline changes in this window. rank counts eligible predecessors.
; The 25-input cap is per agent. Eight agents can fill 200 earlier slots.
; Proposed SQL WHERE scheduled_for <= now ORDER BY scheduled_for,id LIMIT 200.
(push)
(declare-const future Int) (declare-const rank Int)
(assert (and (>= future 0) (>= rank 0)))
(define-fun page () Int 200)
(define-fun slots ((filter-first Bool)) Int
  (ite filter-first page (ite (< future page) (- page future) 0)))
; rank < slots means this row leaves the scheduled queue in this tick.
(define-fun after ((r Int) (filter-first Bool)) Int
  (ite (< r (slots filter-first)) (- 1) (- r (slots filter-first))))
(push)
(assert (and (= future (* 8 25)) (= rank 0) (= (after rank false) rank)))
(echo "DB04_current_due_row_starved_by_eight_agents sat")
(check-sat)
(pop)
(push)
(assert (or (>= (after rank true) rank)
            (and (< rank 200) (>= (after rank true) 0))))
(echo "DB04_fixed_fails_strict_rank_progress_or_eligible_first_page unsat")
(check-sat)
(pop)
(push)
(assert (and (= future 200) (= rank 200) (= (after rank true) 0)
             (= (after (after rank true) true) (- 1))))
(echo "DB04_control_due_row_reached_on_second_tick sat")
(check-sat)
(pop)
(pop)

; DB05  Idempotent enqueue with a shared key and identical input.
; app/agent_runtime_service.rs:903-924,994-1085,6847-6857
; adapters/storage_sql.rs:128-146,210-228,400-410,429-439
; Two independent application lock maps. Initially no row for this key,
; two fresh unique IDs, backlog below limit, no concurrent deletion.
; Existing names do not participate in the database uniqueness constraint.
; Proposed nonnull key uniqueness scoped to tenant and agent. On conflict,
; return the winner after checking the payload matches. tx is commit order.
(push)
(declare-const read-a Int) (declare-const tx-a Int)
(declare-const read-b Int) (declare-const tx-b Int)
(declare-const id-a Int) (declare-const id-b Int)
(assert (and (distinct id-a id-b) (distinct read-a tx-a read-b tx-b)
             (< read-a tx-a) (< read-b tx-b)))
(define-fun result-id ((own-id Int) (other-id Int) (observed Int) (other-tx Int)) Int
  (ite (< other-tx observed) other-id own-id))
(define-fun result-a ((unique Bool)) Int
  (result-id id-a id-b (ite unique tx-a read-a) tx-b))
(define-fun result-b ((unique Bool)) Int
  (result-id id-b id-a (ite unique tx-b read-b) tx-a))
(push)
(assert (distinct (result-a false) (result-b false)))
(echo "DB05_current_same_key_creates_two_inputs sat")
(check-sat)
(pop)
(push)
(assert (or (distinct (result-a true) (result-b true))
            (distinct (result-a true) (ite (< tx-a tx-b) id-a id-b))))
(echo "DB05_fixed_duplicate_or_wrong_winner unsat")
(check-sat)
(pop)
(push)
(assert (and (< read-a read-b tx-b tx-a) (= (result-a true) id-b)))
(echo "DB05_control_both_scan_empty_then_late_writer_reuses_winner sat")
(check-sat)
(pop)
(pop)

; DB06  A worker retains a valid Received snapshot across HTTP cancellation.
; cli/main.rs:3347-3386, http/routes.rs:5139-5161
; adapters/storage_sql.rs:400-410,429-439,460-486,544-568
; app/agent_runtime_service.rs:1917-1958
; Initially received and not deleted. scan, cancel, read and claim are ordered
; database operations. No agent archive, unrelated cancellation or competing
; worker. The current GET filters deleted rows and the absent branch continues.
; A stale full upsert also copies deleted_at = NULL over a concurrent delete.
; Proposed mutually exclusive conditional updates from live received state.
(push)
(declare-const scan Int) (declare-const cancel Int)
(declare-const reread Int) (declare-const claim Int)
(assert (and (distinct scan cancel reread claim) (< scan reread claim) (< scan cancel)))
(define-fun found () Bool (< reread cancel))
(define-fun stale-revive () Bool (and found (< cancel claim)))
; 0 absent, 1 received, 2 consumed, 3 canceled. Only consumed/canceled
; are rejected. Soft deletion removes the row from a filtered reread.
(define-fun read-state () Int (ite found 1 0))
(define-fun current-runs () Bool
  (and (distinct read-state 2) (distinct read-state 3)))
; The current branch handles absent rows as well as a fresh received row.
; Cancellation before claim is the only winner if both operations predicate
; on the row's current state and make it non-received when successful.
(define-fun fixed-cancel-ok () Bool (not (< claim cancel)))
(define-fun fixed-claim-ok () Bool (not (< cancel claim)))
(push)
(assert (and (< cancel reread) (not found) current-runs))
(echo "DB06_current_missing_row_executes_from_cache sat")
(check-sat)
(pop)
(push)
(assert (and stale-revive current-runs))
(echo "DB06_current_successful_delete_overwritten_by_stale_claim sat")
(check-sat)
(pop)
(push)
(assert (or (and fixed-cancel-ok fixed-claim-ok)
            (and (not fixed-cancel-ok) (not fixed-claim-ok))))
(echo "DB06_fixed_both_or_neither_conditional_transition_wins unsat")
(check-sat)
(pop)
(push)
(assert (and (< reread cancel claim) fixed-cancel-ok (not fixed-claim-ok)))
(echo "DB06_control_cancel_after_reread_prevents_execution sat")
(check-sat)
(pop)
(pop)

; DB07  Swarm timeout drops the active turn before explicit lease cleanup.
; app/swarm_service.rs:362-390, app/agent_runtime_service.rs:1731-1755,
; 1825-1848,6558-6595,6869-6879. domain/execution.rs:13.
; adapters/storage_sql.rs:884-936,939-970,997-1017.
; Acquisition at 0. Renewal every 30 seconds grants a 90-second lease.
; Integer seconds, healthy pool, no separate persistent cancel request, no
; process exit, scheduling on time. Dropping a Tokio JoinHandle detaches the
; task. A drop guard in the proposed protocol aborts renewals. Bound assumes
; no in-flight renew operation when dropped. A free lease needs expiry < now.
(push)
(declare-const dropped Int) (declare-const now Int)
(assert (and (> dropped 0) (> now dropped) (distinct (mod dropped 30) 0)))
(define-fun last-heartbeat ((at Int)) Int (* 30 (div at 30)))
(define-fun expiry ((guard Bool)) Int
  (+ (last-heartbeat (ite guard dropped now)) 90))
(define-fun can-recover ((guard Bool)) Bool (< (expiry guard) now))
(push)
(assert (and (= dropped 1) (= now 94) (not (can-recover false))))
(echo "DB07_current_timeout_still_locked_after_93_seconds sat")
(check-sat)
(pop)
(push)
(assert (and (> now (+ dropped 90)) (can-recover false)))
(echo "DB07_current_steady_detached_task_allows_reacquisition unsat")
(check-sat)
(pop)
(push)
(assert (and (> now (+ dropped 90)) (not (can-recover true))))
(echo "DB07_fixed_orphan_survives_full_ttl unsat")
(check-sat)
(pop)
(push)
(assert (and (> dropped 30) (= now (+ dropped 91)) (can-recover true)
             (not (can-recover false))))
(echo "DB07_control_aborted_renewal_frees_initially_renewed_lease sat")
(check-sat)
(pop)
(pop)

; DB08  Expired ownership and a lost cancellation notification.
; adapters/storage_sql.rs:895-935,947-970,1020-1045
; app/agent_runtime_service.rs:1835-1846,2242-2270,6891-6901
; cli/main.rs:1708-1713,3252-3255. The worker's model call survives cancellation
; because its in-memory receiver has not seen a signal. At t=30 it observes a
; rejected renewal, exits the renewal loop only, and the 90-second lease expires.
; Another worker acquires before the old model call returns. Agent still active.
; The fence consults the row inside the same transaction as the write and
; requires live, uncanceled, matching generation. External side effects require
; their own fencing or deduplication contract. Only writes are modeled here.
(push)
(declare-const canceled-at Int) (declare-const second-start Int)
(declare-const first-finish Int) (declare-const seen Bool)
(declare-const archived Bool) (declare-const newer Bool)
(assert (< 0 canceled-at 30))
(assert (and (> second-start 90) (> first-finish second-start)
             (<= first-finish (+ second-start 90))))
(define-fun local-continues () Bool (and (not seen) (not archived)))
(define-fun holder-at-finish () Int (ite newer 2 1))
(define-fun expiry-at-finish () Int (ite newer (+ second-start 90) 90))
(define-fun authorized ((generation Int)) Bool
  (and (= generation holder-at-finish) (<= first-finish expiry-at-finish)
       (or newer (< first-finish canceled-at))))
(push)
(assert (and newer local-continues))
(echo "DB08_current_prior_owner_commits_after_takeover sat")
(check-sat)
(pop)
(push)
(assert (and local-continues (authorized 1)))
(echo "DB08_fixed_canceled_or_replaced_owner_commits unsat")
(check-sat)
(pop)
(push)
(assert (and newer local-continues (authorized 2)))
(echo "DB08_control_new_owner_can_commit sat")
(check-sat)
(pop)

; A rejected receipt alone is too late. In transition_authorized_tool the
; issuing sequence and exact lease must match before a pending tool can
; start, become externally ready, or open a form. Other scope, configuration
; and taint checks are summarized in context-ok. Authorization here means
; the local transition only, never a guarantee about a remote side effect.
(declare-const actor-generation Int)
(declare-const issued Int)
(declare-const current Int)
(declare-const pending Bool)
(declare-const context-ok Bool)
(define-fun old-tool-start () Bool (and local-continues pending context-ok))
(define-fun tool-start () Bool
  (and old-tool-start (= issued current) (authorized actor-generation)))
(push)
(assert (and newer (= actor-generation 1) (= issued current) old-tool-start))
(echo "DB08_earlier_worker_could_open_form_after_takeover sat")
(check-sat)
(pop)
(push)
(assert tool-start)
(assert (or (distinct issued current) (distinct actor-generation holder-at-finish)
            (not pending) (not context-ok)))
(echo "DB08_tool_cannot_start_under_stale_owner_or_wrong_sequence unsat")
(check-sat)
(pop)
(push)
(assert (and tool-start (= actor-generation 2) (= first-finish expiry-at-finish)))
(echo "DB08_control_authorized_tool_at_inclusive_expiry sat")
(check-sat)
(pop)
(pop)

; After a new lease is acquired, run_agent_turn_locked closes an interrupted
; Running turn before the next ordinary queued input. Model arbitrarily many
; unfinished calls from the predecessor. No old owner can create further
; calls after takeover. Cleanup serializes with completions and either closes
; all remaining calls or returns an error. Hold other queue preconditions
; fixed to isolate the all-tools-completed check in stage_continuation.
(push)
(declare-const unresolved Int)
(declare-const prior-running Bool)
(declare-const continuation Bool)
(declare-const lease-still-owned Bool)
(declare-const cleanup-commit Bool)
(declare-const eligible-input Bool)
(declare-const new-results-complete Bool)
(assert (>= unresolved 0))
(define-fun interrupted () Bool (and prior-running (not continuation)))
(define-fun closed () Bool (and interrupted lease-still-owned cleanup-commit))
(define-fun remaining () Int (ite closed 0 unresolved))
(define-fun old-admit () Bool (and interrupted eligible-input))
(define-fun new-admit () Bool (and old-admit closed))
(define-fun prior-blocks () Bool (and new-results-complete (> unresolved 0)))
(define-fun can-resume () Bool (and new-results-complete (= remaining 0)))
(push)
(assert (and old-admit prior-blocks))
(echo "DB08_earlier_orphan_could_strand_unrelated_later_pause sat")
(check-sat)
(pop)
(push)
(assert closed)
(assert (or continuation (not prior-running) (not lease-still-owned) (not cleanup-commit)))
(echo "DB08_successor_cannot_clear_a_waiting_turn_or_another_owner unsat")
(check-sat)
(pop)
(push)
(assert new-admit)
(assert (or (not closed) (and new-results-complete (not can-resume))))
(echo "DB08_interrupted_calls_cannot_strand_next_completed_approval unsat")
(check-sat)
(pop)
(push)
(assert (and new-admit prior-blocks can-resume))
(echo "DB08_control_successor_can_resume_after_closing_orphans sat")
(check-sat)
(pop)
(pop)

; DB09  A root SSE client reconnects after receiving a child frame.
; app/agent_runtime_service.rs:6409-6424, domain/events.rs:411-415
; http/sse.rs:87-116,134-147,193-197, adapters/storage_sql.rs:780-820
; Consider a prefix containing R root and C child frames, ending on a child.
; Each stream starts at sequence 1. Next disconnected event is either the
; next root frame or the next child frame. No concurrent append in the replay.
; Proposed cursor is a gap-free, commit-ordered tree position assigned to each
; durable event in addition to its local sequence. History includes both owners.
(push)
(declare-const roots Int) (declare-const children Int)
(declare-const owner-root Bool)
(assert (and (>= roots 1) (>= children 1)))
(define-fun current-cursor () Int children)
(define-fun next-local () Int (+ 1 (ite owner-root roots children)))
(define-fun replays-next () Bool (and owner-root (> next-local current-cursor)))
(define-fun offset () Int (+ roots children))
; The query returns all rows in the root tree whose committed index > offset.
(declare-const event-index Int)
(assert (> event-index 0))
(define-fun unseen () Bool (>= event-index (+ 1 roots children)))
(define-fun tree-selected () Bool (> event-index offset))
(push)
(assert (and (= roots 1) (= children 3) owner-root (not replays-next)))
(echo "DB09_current_child_cursor_skips_next_root_row sat")
(check-sat)
(pop)
(push)
(assert (and (not owner-root) (> next-local current-cursor) (not replays-next)))
(echo "DB09_current_root_replay_omits_next_child_row sat")
(check-sat)
(pop)
(push)
(assert (and (> roots children) (> roots current-cursor)))
(echo "DB09_current_older_root_rows_repeated_after_smaller_child_cursor sat")
(check-sat)
(pop)
(push)
(assert (xor tree-selected unseen))
(echo "DB09_fixed_committed_prefix_replays_duplicate_or_skips_unseen unsat")
(check-sat)
(pop)
(push)
(assert (and (= roots 1) (= children 3) owner-root
             (= event-index 5) (not replays-next) tree-selected))
(echo "DB09_control_missed_root_row_recovered_by_tree_cursor sat")
(check-sat)
(pop)
(pop)

; DB10  Lagged consumer with persisted, contiguous, in-order events.
; adapters/event_bus.rs:21,84-102 and http/sse.rs:127-148
; The live receiver has not been polled during a burst. The channel retains
; the last 512 entries. No extra deltas are included in this minimal case.
; On lag the adapter logs and drops the error, and the next arrival updates
; the watermark without detecting a gap. Proposed SQL catch-up chooses the
; first missing sequence before consuming a later notification.
(push)
(declare-const seen Int) (declare-const burst Int)
(assert (and (>= seen 0) (> burst 0)))
(define-fun lost () Int (ite (> burst 512) (- burst 512) 0))
(define-fun first-live () Int (+ seen lost 1))
(define-fun gap () Int (- first-live seen 1))
(define-fun first-fixed () Int (ite (> gap 0) (- first-live gap) first-live))
(push)
(assert (and (= seen 0) (= burst 513) (> first-live (+ seen 1))))
(echo "DB10_current_lag_advances_past_durable_event sat")
(check-sat)
(pop)
(push)
(assert (or (<= first-fixed seen) (> first-fixed (+ seen 1))))
(echo "DB10_fixed_first_result_repeated_or_skipped unsat")
(check-sat)
(pop)
(push)
(assert (and (> burst 1024) (> first-live first-fixed) (= first-fixed (+ seen 1))))
(echo "DB10_control_multiple_windows_recover_next_unseen_row sat")
(check-sat)
(pop)
(pop)
