; Compare the old full-scope tool scan with the scoped SQL projections
; over one arbitrary stored resource. Assume the same snapshot of live
; rows and accurate payload identity, with ordering of calls by ID.
(set-logic QF_LIA)
(declare-const in-scope Bool)
(declare-const deleted Bool)
(declare-const tool Bool)
(declare-const program Bool)
(declare-const same-turn Bool)
(declare-const actor-match Bool)
; 0 = absent, 1 = completed, other states (including unknown) are pending.
(declare-const state Int)
(define-fun model () Bool (and in-scope (not deleted) tool (not program)))
(define-fun blocks () Bool (and model (distinct state 1)))
(define-fun contributes () Bool (and model same-turn actor-match))
(define-fun pending () Bool
  (and in-scope tool (not deleted) (distinct (ite (= state 0) 2 state) 1)))
(define-fun issued () Bool
  (and in-scope tool (not deleted) (= state 1) same-turn))
(define-fun selected () Bool (or pending issued))
(push)
(assert (and (not same-turn) (= state 0) blocks))
(echo "CH01_turn_only_or_sql_null_comparison_misses_an_open_call sat")
(check-sat)
(pop)
(push)
; Neither union arm duplicates a row. A blocker from any turn remains
; visible, and the per-turn candidates for actor attribution are identical.
(assert (or (and pending issued)
            (distinct blocks (and pending (not program)))
            (distinct blocks (and selected (not program) (distinct state 1)))
            (distinct contributes (and selected (not program) same-turn actor-match))))
(echo "CH01_scope_and_attribution_survive_projection unsat")
(check-sat)
(pop)
(push)
(assert (and same-turn contributes (= state 1) selected (not blocks)))
(echo "CH01_current_terminal_call_can_attribute_response sat")
(check-sat)
(pop)

; Reverse pages over dense zero-based *ranks* in the initial snapshot.
; Sequence numbers may have gaps. EventWindow returns the previous 16
; ranks or fewer, with an exclusive cursor, from an append-only log.
; For a single required tool ID, track the rank of one possible result.
; An absent result has rank -1. The barrier is the first model output or
; opening encountered in reverse. The same induction applies with only a
; content opening as the boundary when accumulating continued turn costs.
(declare-const tip Int)
(declare-const upper Int)
(declare-const barrier Int)
(declare-const witness Int)
(assert (and (<= 0 barrier) (< barrier upper) (<= upper tip)))
(define-fun lower () Int (ite (> upper 16) (- upper 16) 0))
(define-fun found ((at Int)) Bool (and (<= at witness) (< witness tip)))
(define-fun seen () Bool (or (found upper)
   (and (<= lower witness) (< witness upper) (> witness barrier))))
(push)
(assert (and (= upper tip) (< barrier lower) (<= lower witness) (< witness upper)))
(echo "CH02_result_and_output_can_span_pages sat")
(check-sat)
(pop)
(push)
(assert (< barrier lower))
(assert (or (>= lower upper) (distinct seen (found lower))))
(echo "CH02_older_page_progress_and_result_induction unsat")
(check-sat)
(pop)
(push)
(assert (>= barrier lower))
(assert (distinct seen (and (> witness barrier) (< witness tip))))
(echo "CH03_results_before_the_batch_or_new_appends_cannot_satisfy_it unsat")
(check-sat)
(pop)
(push)
(assert (and (>= barrier lower) (>= witness upper) (< witness tip) seen))
(echo "CH03_control_prior_page_can_satisfy_the_latest_batch sat")
(check-sat)
(pop)
