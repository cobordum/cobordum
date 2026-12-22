; Backlog edit, scheduled release and maintenance invariants. Run with z3 queue.smt2.
; "current" describes e119e3e with numeric aliases. "fixed" describes the implementation
; in the reviewed working tree, "control" exhibits a reachable admissible execution.
; All ranks are integer order keys. Assume committed SQL transactions are serialized
; by the shared agent lock and failures roll back the entire transaction. These are
; protocol checks, not a proof of SQL isolation, external side effects or Rust compilation.
(set-logic QF_LIA)
(define-fun bit ((b Bool)) Int (ite b 1 0))

; DB11  Insertion of a row after an anchor with an adjacent successor.
; Old http/src/routes.rs move_agent_input uses anchor.backlog_order + 1 and
; relies on creation-time tie breaking. New adapters/src/storage_sql/backlog.rs
; WriteTx::edit_waiting_input removes the source, orders the rest and assigns
; dense one-based ranks. Guard each index separately so n=0 and n=1
; still exercise bounds, coverage, front/back and single-anchor moves.
(push)
(declare-const n Int)(declare-const i Int)(declare-const j Int)
(declare-const anchor Int)(declare-const insert Int)
(declare-const slot Int)
(assert (<= 0 insert n))
(define-fun existing ((k Int)) Bool (and (<= 0 k) (< k n)))
(define-fun rank ((k Int)) Int (+ 1 k (bit (>= k insert))))
(define-fun moved () Int (+ 1 insert))
(define-fun inverse () Int (- slot (ite (< slot moved) 1 2)))
(push)
; Old row j, created earlier than the source, sorts before the moved row.
(assert (and (existing i) (existing j) (= i anchor) (= j (+ anchor 1))))
(assert (= (+ 1 j) (+ 2 anchor)))
(echo "DB11_current_after_collides_with_successor sat")
(check-sat)
(pop)
(push)
(assert (or (not (<= 1 moved (+ n 1)))
            (and (existing i) (or (not (<= 1 (rank i) (+ n 1))) (= (rank i) moved)))
            (and (existing i) (existing j) (< i j) (>= (rank i) (rank j)))
            ; Every other destination slot maps back to an original row.
            (and (<= 1 slot (+ n 1)) (distinct slot moved)
                 (or (not (existing inverse)) (distinct (rank inverse) slot)))
            (and (existing anchor) (= insert (+ anchor 1)) (distinct moved (+ 1 (rank anchor))))
            (and (existing anchor) (= insert anchor) (distinct (rank anchor) (+ 1 moved)))
            (and (= insert 0) (distinct moved 1))
            (and (= insert n) (distinct moved (+ n 1)))))
(echo "DB11_fixed_ranks_collide_reorder_others_or_miss_position unsat")
(check-sat)
(pop)
(push)
(assert (and (existing i) (existing j) (= i anchor) (= j (+ anchor 1)) (= insert j)))
(assert (< (rank i) moved (rank j)))
(echo "DB11_control_adjacent_rows_make_space sat")
(check-sat)
(pop)
(pop)

; DB12  Worker saw A at the head. Another client moves B to the front before
; A's claim. Both inputs initially received. Old runtime claims by cached ID.
; adapters/src/storage_sql.rs claim_input and backlog.rs has_earlier_input
; use the current tuple (delivery priority, rank, timestamp, id) under lock.
(push)
(declare-const snapshot Int)(declare-const move Int)(declare-const claim Int)
(assert (distinct snapshot move claim))
(assert (< snapshot claim))(assert (< snapshot move))
; The integer timestamp and ID projections preserve database order. An
; input can be claimed iff no received sibling has a smaller tuple.
(declare-const pa Int)(declare-const pb Int)
(declare-const ra Int)(declare-const rb Int)
(declare-const ta Int)(declare-const tb Int)
(declare-const ia Int)(declare-const ib Int)
(assert (and (<= 0 pa 1) (<= 0 pb 1) (distinct ia ib)))
(define-fun earlier ((p Int) (r Int) (t Int) (id Int)
                     (p2 Int) (r2 Int) (t2 Int) (id2 Int)) Bool
    (or (< p p2)
        (and (= p p2) (or (< r r2)
             (and (= r r2) (or (< t t2) (and (= t t2) (< id id2))))))))
(define-fun claim-a () Bool (not (earlier pb rb tb ib pa ra ta ia)))
(define-fun claim-b () Bool (not (earlier pa ra ta ia pb rb tb ib)))
; In the stale-head race both priorities are identical. Moving B to
; the front shifts A to rank two iff the edit commits before claim.
(define-fun race () Bool
  (and (= pa pb) (= ra (+ 1 (bit (< move claim)))) (= rb (- 2 (bit (< move claim))))))
(push)
(assert (and race (< move claim) (< rb ra)))
(echo "DB12_current_old_head_bypasses_move sat")
(check-sat)
(pop)
(push)
(assert (or (= claim-a claim-b)
            (and race (xor claim-a (< claim move)))
            (and (distinct pa pb) (xor claim-a (< pa pb)))
            (and (= pa pb) (distinct ra rb) (xor claim-a (< ra rb)))
            (and (= pa pb) (= ra rb) (distinct ta tb) (xor claim-a (< ta tb)))
            (and (= pa pb) (= ra rb) (= ta tb) (xor claim-a (< ia ib)))))
(echo "DB12_fixed_wrong_head_claimed_or_valid_claim_lost unsat")
(check-sat)
(pop)
(push)
(assert (and race (< claim move) claim-a))
(echo "DB12_control_claim_wins_before_move sat")
(check-sat)
(pop)
(pop)

; DB13  Idempotent replay after a mode change. -1 denotes absent, 0 queued, 1 steering.
; app/src/agent_runtime_service/input_queue.rs insert_input accepts original mode.
; adapters/src/storage_sql/backlog.rs edit_waiting_input records the old mode
; before the first change and leaves it alone thereafter. Other identity fields
; match and remain unchanged. Prove persistence for any number of edits.
(push)
(declare-const original Int)(declare-const request Int)
(assert (and (<= 0 original 1) (<= 0 request 1)))
(define-fun remember ((stored Int) (current Int) (next Int)) Int
    (ite (and (= stored -1) (distinct next current)) current stored))
(define-fun accepts ((stored Int) (current Int)) Bool
    (= request (ite (= stored -1) current stored)))
(define-fun changed () Int (- 1 original))
(define-fun restored () Int (- 1 changed))
(define-fun after-first () Int (remember -1 original changed))
(define-fun after-second () Int (remember after-first changed restored))
(declare-const stored Int)(declare-const current Int)(declare-const next-mode Int)
(assert (and (<= 0 current 1) (<= 0 next-mode 1)))
(define-fun tracked ((saved Int) (live Int)) Bool
    (or (= saved original) (and (= saved -1) (= live original))))
(define-fun after-edit () Int (remember stored current next-mode))
(push)
(assert (= request original))
(assert (not (accepts -1 changed)))
(echo "DB13_current_same_request_fails_after_mode_change sat")
(check-sat)
(pop)
(push)
(assert (tracked stored current))
(assert (or (not (tracked -1 original))
            (not (tracked after-edit next-mode))
            (xor (= request original) (accepts -1 original))
            (xor (= request original) (accepts after-edit next-mode))))
(echo "DB13_fixed_mode_changes_alter_replay_identity unsat")
(check-sat)
(pop)
(push)
(assert (and (= original 0) (= request original) (= changed 1) (= restored 0)
             (accepts after-first changed) (accepts after-second restored)))
(echo "DB13_control_replay_succeeds_after_both_edits sat")
(check-sat)
(pop)
(pop)

; DB14  Due scheduled input S predates received input R. Prior maintenance
; changed only S.state and left S's old rank before R. New release_scheduled_input
; calls next_input_order under the admission lock, leaving S scheduled on full.
; Assume the signed order counter has room. No dispatch occurs until commit.
(push)
(declare-const sr Int)(declare-const rr Int)(declare-const max-rank Int)
(declare-const cap Int)(declare-const pending Int)
(assert (and (< 0 sr rr) (<= rr max-rank) (< 0 cap) (<= 1 pending cap)))
(define-fun admitted () Bool (< pending cap))
(define-fun released-rank () Int (ite admitted (+ 1 max-rank) sr))
(define-fun final-size () Int (+ pending (bit admitted)))
(push)
(assert (or (< sr rr) (> (+ 1 pending) cap)))
(echo "DB14_current_scheduled_input_jumps_queue_or_overfills sat")
(check-sat)
(pop)
(push)
(assert (or (> final-size cap) (and admitted (<= released-rank rr))
            (and (not admitted) (not (= released-rank sr)))))
(echo "DB14_fixed_schedule_violates_tail_capacity_or_retry unsat")
(check-sat)
(pop)
(push)
(assert (and admitted (= cap final-size) (> released-rank rr)))
(echo "DB14_control_last_slot_appends_after_existing_content sat")
(check-sat)
(pop)
(push)
(assert (and (= pending cap) (not admitted) (= released-rank sr)))
(echo "DB14_control_full_queue_defers_schedule sat")
(check-sat)
(pop)
(pop)

; DB15  Admission and scheduled release both see one vacant slot. Their
; common mutex is the SQL agent row (PG) or immediate writer (SQLite).
; adapters/src/storage_sql/transactions.rs enqueue and next_input_order,
; adapters/src/storage_sql.rs release_scheduled_input.
(push)
(declare-const limit Int)(declare-const count Int)
(declare-const admission Int)(declare-const release Int)
(assert (and (< 0 limit) (= count (- limit 1)) (distinct admission release)))
(define-fun takes-slot ((at Int) (other Int)) Bool
    (< (+ count (bit (< other at))) limit))
(define-fun final () Int (+ count (bit (takes-slot admission release)) (bit (takes-slot release admission))))
(push)
(assert (and (< count limit) (> (+ count 2) limit)))
(echo "DB15_current_shared_vacancy_taken_twice sat")
(check-sat)
(pop)
(push)
(assert (not (= final limit)))
(echo "DB15_fixed_two_claimants_do_not_fill_exactly_one_slot unsat")
(check-sat)
(pop)
(push)
(assert (and (< release admission) (= final limit) (takes-slot release admission)))
(echo "DB15_control_release_wins_last_slot sat")
(check-sat)
(pop)
(pop)

; DB16  Bounded renewal of a 30-second maintenance lease.
; app/src/platform_service.rs run_maintenance_cycle renews after 10 seconds.
; adapters/src/storage_sql.rs try_advisory_leader_lock allows takeover only
; when expiry < now. Assume a common clock, polling + database latency <20s,
; no hung external service, and an active holder throughout each renewal.
; An inductive step shows no gap between consecutive successful renewals.
(push)
(declare-const last Int)(declare-const latency Int)(declare-const takeover Int)
(assert (and (<= 0 last) (<= 0 latency) (< latency 20)))
(define-fun next () Int (+ last 10 latency))
(push)
(assert (and (> takeover (+ last 30)) (< takeover (+ last 60))))
(echo "DB16_current_long_cycle_admits_another_leader sat")
(check-sat)
(pop)
(push)
(assert (and (<= last takeover next) (> takeover (+ last 30))))
(echo "DB16_fixed_takeover_during_bounded_renewal_interval unsat")
(check-sat)
(pop)
(push)
(assert (and (= latency 19) (> next last) (> takeover (+ next 30))))
(echo "DB16_control_stopped_renewer_allows_failover sat")
(check-sat)
(pop)
(pop)


; DB17  A valid queued-to-steering change requests cancellation of a
; previously open interaction and its parent. The earlier HTTP promote
; handler promoted without observing that flag. In the new code the row
; edits, interaction CAS, and tool CAS are one transaction (backlog.rs
; apply_cancellations and edit_waiting_input). Model exactly the rows in
; the caller's snapshot. A new interaction created later is out of scope.
(push)
(declare-const queued Bool)(declare-const interaction-open Bool)
(declare-const tool-eligible Bool)(declare-const fault Bool)
(define-fun stage-mode () Bool queued)
(define-fun stage-interaction () Bool (and stage-mode interaction-open))
(define-fun stage-tool () Bool (and stage-interaction tool-eligible))
(define-fun rollback () Bool (or fault (not stage-tool)))
(define-fun changed-mode () Bool (and stage-mode (not rollback)))
(define-fun canceled-interaction () Bool (and stage-interaction (not rollback)))
(define-fun canceled-tool () Bool (and stage-tool (not rollback)))
(push)
; Old behavior: queued input was promoted but no cancellation was written.
(assert (and queued interaction-open tool-eligible (not fault)))
(assert (> (bit queued) 0))
(echo "DB17_current_promotion_without_requested_cancellations sat")
(check-sat)
(pop)
(push)
(assert (or (distinct changed-mode canceled-interaction)
            (distinct changed-mode canceled-tool)
            (and changed-mode (not (and queued interaction-open tool-eligible (not fault))))))
(echo "DB17_fixed_partial_or_stale_commit unsat")
(check-sat)
(pop)
(push)
(assert (and changed-mode canceled-interaction canceled-tool))
(echo "DB17_control_eligible_group_commits sat")
(check-sat)
(pop)
(push)
(assert (and stage-interaction (not tool-eligible) (not changed-mode) (not canceled-interaction)))
(echo "DB17_control_stale_tool_rolls_back_earlier_writes sat")
(check-sat)
(pop)
(pop)

; DB18. Retiring a terminal row must neither release its scoped replay key
; nor release a delivered peer-message slot. Model one exact agent, kind and
; client key under the per-agent lock. An unrelated key is independent.
; Abstract the storage lookup as exact equality, including after retirement.
; There is no assumption about which contender acquires the lock first.
(push)
(declare-const named Bool)
(declare-const same-key Bool)
(declare-const present Bool)
(declare-const spent Bool)
(declare-const terminal Bool)
(declare-const exact Bool)
(declare-const committed Bool)
(declare-const peer Bool)
(declare-const canceled Bool)
(declare-const rest Int)
(declare-const prior-slots Int)
(assert (and (>= rest 0) (>= prior-slots 0)))
(define-fun retire () Bool (and present terminal exact committed))
(define-fun kept () Bool (and present (not retire)))
(define-fun receipt () Bool (or spent (and retire named)))
(define-fun occupied ((p Bool) (s Bool)) Bool
  (and same-key (or (and p named) s)))
(define-fun slot () Bool (and peer (not canceled)))
(define-fun used-before () Int
  (+ rest prior-slots (bit (and present slot))))
(define-fun used-after () Int
  (+ rest prior-slots (bit (and retire slot)) (bit (and kept slot))))
(push)
(assert (and (occupied present spent) (not (occupied kept spent))
             retire slot (= used-before 1)))
(echo "DB18_hard_delete_loses_the_replay_key_and_quota_slot sat")
(check-sat)
(pop)
(push)
(assert (or (xor (occupied present spent) (occupied kept receipt))
            (distinct used-before used-after)))
(echo "DB18_retirement_preserves_key_occupancy_and_peer_quota unsat")
(check-sat)
(pop)
(push)
(assert (or (not committed) (not terminal) (not exact)))
(assert (or (distinct present kept) (distinct spent receipt)))
(echo "DB18_stale_or_failed_cleanup_has_no_effect unsat")
(check-sat)
(pop)
(push)
(assert (and retire named same-key (not spent) receipt (not kept) (= used-after 1) slot))
(echo "DB18_control_expired_peer_body_keeps_a_key_and_slot sat")
(check-sat)
(pop)
(push)
(assert (and retire named (not same-key) receipt (not (occupied kept receipt))
             canceled peer (= used-after 0)))
(echo "DB18_control_unrelated_key_and_canceled_message_do_not_block_admission sat")
(check-sat)
(pop)
(pop)
