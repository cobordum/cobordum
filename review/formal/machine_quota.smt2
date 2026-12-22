; Rust links: machine/policy.rs PoolUsage::admits and MachineLimits::allocation,
; agent_runtime_service/machine_provisioning.rs reservation, and
; process_contract/machine_api.rs pool_reservation_counts_across_projects_before_provider_returns.
; Totals count active, pending and deleting reservations until successful release.
; Check one dimension at a time (machines, CPU, MB). Missing cap = -1.
; A count charge is 1, Blaxel CPU is 0. Unknown sizes concern CPU and memory only.
; The model assumes the transaction ordering of the pool row lock and stable
; policy during each admission. It covers requested units, not VM behavior,
; external cleanup, progress, transaction isolation, or changing the limits
; below previously committed usage. Rust tests separately exercise those locks.
(set-logic QF_LIA)
(define-fun limit ((n Int)) Bool (and (>= n -1) (<= n 2147483647)))
(define-fun counter ((n Int)) Bool (and (>= n 0) (<= n 18446744073709551615)))
(define-fun charge ((n Int)) Bool (and (>= n 0) (<= n 2147483647)))
(define-fun fits ((used Int) (delta Int) (cap Int) (unknown Bool)) Bool
  (and (counter (+ used delta))
       (or (= cap -1) (and (not unknown) (<= (+ used delta) cap)))))
(declare-const used Int)
(declare-const a Int)
(declare-const b Int)
(declare-const cap Int)
(declare-const unknown Bool)
(assert (and (counter used) (charge a) (charge b) (limit cap)))
(push)
; Before the HTTP decoder handled max_total_*, all three caps were lost.
(assert (and (= cap 0) (= used 0) (= a 1) (fits used a -1 false)))
(echo "MQ01_old_ignored_zero_quota_allowed_a_reservation sat")
(check-sat)
(pop)
(push)
(assert (fits used a cap unknown))
(assert (or (not (counter (+ used a)))
            (and (>= cap 0) (or unknown (> (+ used a) cap)))))
(echo "MQ01_admitted_charges_are_representable_and_safe_under_a_bounded_quota unsat")
(check-sat)
(pop)
(push)
(assert (and (= used 1) (= a 2) (= cap 3) (fits used a cap false)))
(echo "MQ01_control_exactly_fill_last_available_units sat")
(check-sat)
(pop)
(push)
(assert (and (= a 1) (= cap 0)))
(assert (fits used a cap unknown))
(echo "MQ01_zero_machine_count_blocks_every_reservation unsat")
(check-sat)
(pop)

; p and q are project totals inside the pool. Reusing the same project
; charges the second request against the first project's updated usage.
(declare-const p Int)
(declare-const q Int)
(declare-const pc Int)
(declare-const qc Int)
(declare-const same Bool)
(assert (and (counter p) (counter q) (limit pc) (limit qc)
  (ite same (and (= p q) (= pc qc) (<= p used)) (<= (+ p q) used))))
(define-fun first () Bool (and (fits used a cap false) (fits p a pc false)))
(define-fun before-second () Int (+ q (ite same a 0)))
(define-fun second () Bool
  (and (fits (+ used a) b cap false) (fits before-second b qc false)))
(push)
; Without the shared lock two individually admissible reads can overbook.
(assert (and (not same) (= cap 1) (= pc 1) (= qc 1) (= a 1) (= b 1)
    first (fits used b cap false) (fits q b qc false) (> (+ used a b) cap)))
(echo "MQ02_independent_project_snapshot_witness sat")
(check-sat)
(pop)
(push)
(assert (and first second))
(assert (or (and (>= cap 0) (> (+ used a b) cap))
            (and (>= pc 0) (> (+ p a (ite same b 0)) pc))
            (and (>= qc 0) (> (+ before-second b) qc))))
(echo "MQ02_pool_serialization_excludes_overbooking_for_same_and_distinct_projects unsat")
(check-sat)
(pop)
(push)
(assert (and (not same) (= cap 2) (= pc 1) (= qc 1) (= a 1) (= b 1) first second))
(echo "MQ02_control_two_projects_can_use_two_slots sat")
(check-sat)
(pop)

; An allocation retains its original charge until confirmation. Changing
; defaults must not change this charge. Deletion pending is still counted.
(declare-const confirmed Bool)
(declare-const next-default Int)
(assert (charge next-default))
(define-fun carried () Int (+ used (ite confirmed 0 a)))
(push)
(assert (and first (= cap 3) (= used 0) (= a 3) (= next-default 1) (= b 2)
  (not confirmed) (fits (+ used next-default) b cap false) (> (+ carried b) cap)))
(echo "MQ03_recomputing_prior_charges_from_new_defaults_can_overbook sat")
(check-sat)
(pop)
(push)
(assert (and first (not confirmed) (>= cap 0) (fits carried b cap false)))
(assert (> (+ used a b) cap))
(echo "MQ03_unconfirmed_deletion_cannot_free_quota unsat")
(check-sat)
(pop)
(push)
(assert (and first confirmed (= cap 1) (= a 1) (= b 1) (fits carried b cap false)))
(echo "MQ03_control_confirmed_deletion_releases_capacity sat")
(check-sat)
(pop)

; MQ04. agent_runtime_service/initial_machines.rs claim and complete,
; machine_provisioning.rs tx.replace(row, claim) and tx.replace(claim, next).
; Two workers read the same pending row. Its job, agent config, pool and
; grant are fixed. The first claims the row before provider I/O. By the
; second commit it is still reserved (0), published (1), or failed (2).
; Compare pending state and progress, both covered by full row replacement.
; This assumes compare-and-write and atomic worker transactions. It cannot
; establish provider-side exactly-once execution, eventual progress or
; recovery of missing acknowledgements.
(declare-const requested Int)
(declare-const done Int)
(declare-const outcome Int)
(assert (and (<= 0 done) (< done requested) (<= requested 4294967295)
             (<= 0 outcome) (<= outcome 2)))
(define-fun after-done () Int (+ done (ite (= outcome 1) 1 0)))
(define-fun after-pending () Bool (and (= outcome 1) (< after-done requested)))
(define-fun second-claim ((snapshot-done Int)) Bool
  (and after-pending (= snapshot-done after-done) (< snapshot-done requested)))
(push)
; A state-only comparison accepts the same snapshot after an intervening
; publish if any requests remain. This is a stale attempt on a new unit.
(assert (and (= done 0) (= requested 2) after-pending))
(echo "MQ04_reusing_a_pending_state_alone_can_claim_a_later_unit sat")
(check-sat)
(pop)
(push)
(assert (or (second-claim done) (> after-done requested) (> after-done 4294967295)))
(echo "MQ04_a_stale_snapshot_cannot_claim_again_and_progress_stays_bounded unsat")
(check-sat)
(pop)
(push)
(assert (and (= requested 2) (= done 0) (second-claim after-done)))
(echo "MQ04_control_fresh_snapshot_can_reserve_the_next_unit sat")
(check-sat)
(pop)

; MQ05. machine_maintenance/idle.rs claim_idle, processes.rs session_for.
; Serialize a new offer and a maintenance claim on the same runtime and
; project. The winning offer creates a queued row. The winning claim first
; revokes machine access. Assume no intervening process termination. The
; source tests drive real transactions, this model abstracts field reads.
(declare-const offer-first Bool)
(declare-const idle-due Bool)
(declare-const recent-work Bool)
(declare-const already-busy Bool)
(declare-const fresh-machine Bool)
(declare-const fresh-pool Bool)
(declare-const observed-running Bool)
(declare-const offline-grace Bool)
(declare-const protection-enabled Bool)
(define-fun retire ((busy Bool)) Bool
  (and fresh-machine (not busy)
       (or (and idle-due (not recent-work))
           (and fresh-pool observed-running offline-grace protection-enabled))))
(define-fun claimed () Bool (retire (or already-busy offer-first)))
(define-fun offered () Bool (or offer-first (not claimed)))
(push)
; Without the busy recheck, an old idle snapshot could retire a machine
; immediately after another transaction had accepted a process offer.
(assert (and offer-first (not already-busy) (retire already-busy)))
(echo "MQ05_unlocked_idle_snapshot_can_overlap_an_offer sat")
(check-sat)
(pop)
(push)
(assert claimed)
(assert (or offered already-busy (not fresh-machine)))
(echo "MQ05_serialized_retirement_excludes_active_work_and_stale_machine_rows unsat")
(check-sat)
(pop)
(push)
(assert (and claimed (or (not idle-due) recent-work)))
(assert (or (not fresh-pool) (not observed-running) (not offline-grace) (not protection-enabled)))
(echo "MQ05_early_retirement_requires_every_runtime_protection_gate unsat")
(check-sat)
(pop)
(push)
(assert (and claimed idle-due (not protection-enabled)))
(echo "MQ05_control_idle_machine_can_retire_without_provider_observation sat")
(check-sat)
(pop)
