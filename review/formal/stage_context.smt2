; open_factory_service::prompts::{decided_leaf,stage_context}. Model prompt boundaries,
; where every completed non-denied visit has finished evaluating all gates.
; Assume unique stage names, stable indices and denial flags, and faithful
; restoration of spans, answers and turn counters. A worker response can fill
; a paused leaf in place. Indices are zero-based and -1 represents absence.
(set-logic QF_UFLIA)
(declare-fun blocked (Int) Bool)
(define-fun min2 ((x Int) (y Int)) Int (ite (< x y) x y))
(define-fun bound ((n Int) (active Bool) (decided Int) (last Int)) Bool
  (and (<= -1 last) (< last n) (=> active (>= last 0))
       (= decided (ite active last -1))))
(push)
(assert (not (bound 0 false -1 -1)))
(echo "SCX01_empty_history_has_no_decided_leaf unsat")
(check-sat)
(pop)

; Induction over visits to one scoped gate. A pending body has not appended
; a span. A denied visit invalidates every decision of this stage. A skipped
; gate also clears its decision. A new answer refers to the terminal leaf.
; n is the raw record count at entry (first_record), end after the body.
; The compiled start cannot target end. Every completed visit therefore
; spans at least one leaf, including on worker or human resumption.
(declare-const n Int)
(declare-const active Bool)
(declare-const decided Int)
(declare-const last Int)
(declare-const end Int)
(declare-const complete Bool)
(declare-const denied Bool)
(declare-const answered Bool)
(assert (and (<= 0 n end) (bound n active decided last)
             (=> (or denied complete) (< n end))))
(define-fun terminal () Int (ite (< n end) (- end 1) -1))
(define-fun scan () Int (ite complete (ite denied -1 terminal) last))
(define-fun next-active () Bool (ite complete (and (not denied) answered) active))
(define-fun next-decision () Int
  (ite complete (ite (or denied (not answered)) -1 terminal) decided))
; A non-denied visit has no blocked row in its span, including its end.
(define-fun eligible ((idx Int)) Bool (or (= idx -1) (not (blocked idx))))
(assert (and (eligible last) (=> (and complete (not denied)) (eligible terminal))))
(push)
(assert (or (not (bound end next-active next-decision scan)) (not (eligible scan))))
(echo "SCX01_last_span_stays_bound_to_the_actual_decision unsat")
(check-sat)
(pop)
; A succeeding stage could previously route on the stale approval after
; a denied revisit, even if an intervening stage paused for another gate.
(define-fun old-route () Bool (ite (and complete (not denied)) answered active))
(push)
(assert (and active complete denied (blocked terminal) old-route (not next-active)))
(echo "SCX01_skipping_evaluation_alone_keeps_a_stale_approval sat")
(check-sat)
(pop)
(push)
(assert (and active complete denied))
(assert (or next-active (>= next-decision 0) (>= scan 0)))
(echo "SCX01_no_approval_survives_a_denied_revisit unsat")
(check-sat)
(pop)
(push)
(assert (and active (>= decided 0) complete (not denied) answered
             (> end (+ n 1)) (> next-decision decided) (= scan next-decision)))
(echo "SCX01_reapproval_can_advance_to_a_new_terminal_leaf sat")
(check-sat)
(pop)

; Check an older saved answer map before consumption. For a fixed name and
; answer, group the other stages by whether any contains this exact pair.
; A bare reference outside this stage is legal only for a unique gate name.
(declare-const scoped-pair Bool)
(declare-const bare-pair Bool)
(declare-const another-pair Bool)
(declare-const unique-name Bool)
(assert (=> unique-name (not another-pair)))
(define-fun accept-saved () Bool
  (and (=> scoped-pair (>= scan 0))
       (=> bare-pair (or scoped-pair another-pair))))
(push)
(assert (and complete denied accept-saved))
(assert (or scoped-pair (and unique-name bare-pair)))
(echo "SCX07_no_stale_scoped_or_unique_bare_approval_after_restore unsat")
(check-sat)
(pop)
(push)
(assert (and complete denied another-pair bare-pair accept-saved (not scoped-pair)))
(echo "SCX07_other_stage_can_record_a_fresh_choice_under_the_same_name sat")
(check-sat)
(pop)

; Stable projection. n counts raw rows and m counts non-denied rows.
; original maps a retained rank to the raw index printed in the prompt.
; The empty prefix has m=0. Check the step at arbitrary ranks a,b and
; arbitrary raw row x. A denied row contributes no rank. Otherwise append
; n at rank m, preserving all old ranks and covering the new row.
(declare-const m Int)
(declare-fun original (Int) Int)
(assert (<= 0 m n))
(define-fun rank ((r Int)) Bool (and (<= 0 r) (< r m)))
(define-fun valid ((r Int)) Bool
  (=> (rank r) (and (<= 0 (original r)) (< (original r) n) (not (blocked (original r))))))
(define-fun strict ((a Int) (b Int)) Bool
  (=> (and (rank a) (rank b) (< a b)) (< (original a) (original b))))
(define-fun size-after () Int (ite (blocked n) m (+ m 1)))
(define-fun after ((r Int)) Int (ite (= r m) n (original r)))
(declare-const a Int)
(declare-const b Int)
(push)
(assert (and (valid a) (valid b) (strict a b) (<= 0 a b) (< b size-after)))
(assert (or (< (after a) 0) (> (after a) n) (blocked (after a))
            (and (< a b) (>= (after a) (after b)))))
(echo "SCX05_projection_is_strictly_increasing_and_omits_every_denial unsat")
(check-sat)
(pop)
(declare-const x Int)
(push)
(assert (and (<= 0 x n) (not (blocked x))
             (=> (< x n) (and (rank a) (= (original a) x)))))
(assert (let ((r (ite (= x n) m a)))
          (or (< r 0) (>= r size-after) (distinct (after r) x))))
(echo "SCX05_projection_keeps_every_eligible_original_index unsat")
(check-sat)
(pop)

; A denied row consumes no worker turn. With zero successful leaves even
; an existing driver has never seen the task. An empty projection returns
; only the full initial task when present, before writing gates or outputs.
(declare-const task Int)
(declare-const turns Int)
(declare-const inline Bool)
(assert (and (<= 0 task) (<= 0 turns) (=> (= m 0) (= turns 0))))
; Each new driver starts at zero. Dispatch can advance its counter by
; multiple turns, while a blocked worker does not dispatch at all.
(declare-const increment Int)
(push)
(assert (<= 0 increment))
(assert (or (distinct (= size-after 0) (and (= m 0) (blocked n)))
            (and (= size-after 0) (> (+ turns (ite (blocked n) 0 increment)) 0))))
(echo "SCX06_all_denied_prefixes_preserve_empty_history_and_unused_drivers unsat")
(check-sat)
(pop)
(define-fun slots () Int (min2 m 4))
(define-fun empty () Bool (= slots 0))
(define-fun fresh () Bool (or (not inline) (= turns 0)))
(define-fun excerpt () Int (ite fresh (ite empty task (min2 task 2000)) 0))
(push)
(assert (and (> n 0) (= m 0)))
(assert (or (not empty) (distinct excerpt task)))
(echo "SCX06_denied_prefix_never_spends_the_first_task_or_supplies_history unsat")
(check-sat)
(pop)
(push)
(assert (and (= n 3) (= m 0) (blocked 0) (blocked 1) (blocked 2)
             inline (= task 9000) empty (= excerpt 9000)))
(echo "SCX06_first_actual_worker_after_three_denials_sees_the_full_task sat")
(check-sat)
(pop)

; Reverse-filter-take(4)-reverse gives the suffix of retained ranks.
; The maximum scoped decision is eligible, hence it has an original
; index in the projection. Instantiate the two induction lemmas above
; at the ranks compared by the implementation.
(declare-const other Int)
(declare-const anchor Int)
(assert (and (> m 0) (<= -1 other) (< other n) (eligible other)))
(define-fun latest () Int (ite (> other decided) other decided))
(assert (ite (= latest -1) (= anchor -1) (and (rank anchor) (= (original anchor) latest))))
(define-fun start () Int (- m slots))
(assert (and (valid start) (strict anchor start) (strict start anchor)))
(define-fun chosen ((i Int)) Int
  (ite (and (= i 0) (<= 0 latest) (< latest (original start))) anchor (+ start i)))
(define-fun included ((r Int)) Bool
  (let ((i (ite (< r start) 0 (- r start))))
    (and (<= 0 i) (< i slots) (= (chosen i) r))))
(push)
(assert (and (= n 7) (= m 7) (= decided 1) (= other -1) (= anchor 1)
             (< latest (original start)) (included anchor)))
(echo "SCX02_last_four_alone_lose_a_decision_on_the_third_review sat")
(check-sat)
(pop)
(push)
(assert (>= latest 0))
(assert (not (included anchor)))
(echo "SCX02_the_latest_decided_leaf_is_always_selected unsat")
(check-sat)
(pop)
(declare-const i Int)
(push)
(assert (and (<= 0 i) (< i slots) (valid (chosen i))
             (strict (chosen i) (chosen (+ i 1)))))
(assert (or (< slots 1) (> slots 4) (not (rank (chosen i)))
            (blocked (original (chosen i)))
            (and (< (+ i 1) slots) (>= (original (chosen i)) (original (chosen (+ i 1)))))))
(echo "SCX02_slots_are_valid_strictly_increasing_and_unique unsat")
(check-sat)
(pop)
(push)
(assert (and (rank i) (>= i (- m 3))))
(assert (not (included i)))
(echo "SCX02_pinning_never_displaces_the_three_newest_leaves unsat")
(check-sat)
(pop)
(push)
(assert (and (= n 8) (= m 5) (= latest 1) (= anchor 0)
             (= (original 0) 1) (= (original 1) 3) (= (original 2) 4)
             (= (original 3) 6) (= (original 4) 7) (blocked 0) (blocked 2) (blocked 5)
             (= (original (chosen 0)) 1) (= (original (chosen 1)) 4)
             (= (original (chosen 2)) 6) (= (original (chosen 3)) 7)))
(echo "SCX05_denials_make_ranks_differ_from_output_numbers_without_rebinding sat")
(check-sat)
(pop)

; Subsequent turns only. Counts are Unicode scalar values.
(declare-const used Int)
(declare-const line Int)
(declare-const omitted Bool)
(assert (and (<= 0 used 4000) (<= 1 line)))
(define-fun remaining () Int (- 4000 used))
(define-fun fits () Bool (<= (min2 line (+ remaining 1)) remaining))
(define-fun written () Int (+ used (ite fits line 0)))
(push)
(assert (or (> written 4000) (distinct fits (<= line remaining))
            (and inline (> turns 0) (distinct excerpt 0))
            (and (or (not inline) (= turns 0)) (distinct excerpt (min2 2000 task)))))
(echo "SCX03_whole_gate_lines_fit_and_only_fresh_workers_get_the_excerpt unsat")
(check-sat)
(pop)

(push)
(assert (and (not inline) (> turns 0) (= task 40) (= excerpt task)
             (= used 3900) (= line 100) fits (= written 4000)))
(echo "SCX03_new_child_after_driver_turns_and_exactly_fitting_gate_line sat")
(check-sat)
(pop)

; Headers include the task newline, omission marker and two separators.
; A worker may have no decisions. Omitting that entire block also
; increases the maximum space available to each output slot.
(declare-const has-gates Bool)
(assert (=> (>= latest 0) has-gates))
(define-fun reserved () Int
  (+ 24 (ite (> excerpt 0) (+ 15 excerpt 2) 0)
     (ite has-gates (+ 23 written (ite (or omitted (not fits)) 31 0) 2) 0)))
(define-fun free () Int (- 32000 reserved))
(define-fun share () Int
  (ite (= slots 1) free (ite (= slots 2) (div free 2)
    (ite (= slots 3) (div free 3) (div free 4)))))
(define-fun cap () Int (min2 8000 share))
(define-fun total () Int
  (+ reserved cap (ite (>= slots 2) cap 0) (ite (>= slots 3) cap 0) (ite (= slots 4) cap 0)))
(push)
(assert (and (= slots 4) (> excerpt 0) (> (+ reserved (* 4 8000)) 32000)))
(echo "SCX04_independent_output_caps_alone_can_exceed_the_total_budget sat")
(check-sat)
(pop)
(push)
(assert (or (< free 0) (<= cap 0) (> cap 8000) (> total 32000)))
(echo "SCX04_all_selected_outputs_and_metadata_fit_the_context_budget unsat")
(check-sat)
(pop)
(push)
(assert (and (= slots 4) inline (= turns 1) (not has-gates)
             (= reserved 24) (= cap 7994) (= total 32000)))
(echo "SCX04_four_outputs_without_decisions_can_fill_the_budget sat")
(check-sat)
(pop)
; The label contains at most 512 bytes of names. The rest of the
; header, including the decimal record number, fits in 64 characters.
; Oversized names are replaced by a shorter fixed label.
(push)
(assert (< (- cap (+ 512 64)) 5000))
(echo "SCX04_long_labels_still_leave_room_for_output unsat")
(check-sat)
(pop)
(push)
(assert (and (= n 7) (= latest 1) inline (= turns 0) (= task 9000)
             (= used 3999) (= line 9000) (not fits) (= excerpt 2000) (= total 32000)))
(echo "SCX04_restored_unused_driver_can_fill_the_budget_with_an_old_decision sat")
(check-sat)
(pop)
