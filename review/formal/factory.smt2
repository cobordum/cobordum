; Behavioral review of e119e3e. Run with z3 factory.smt2.
; Each echo identifies a query and its expected result. *_current_* shows a
; witness allowed by a model of baseline code at e119e3e. *_fixed_* refutes a bad
; outcome under a corrected rule. *_control_* exercises successful paths.
; These are executable specifications with explicit assumptions, not a proof
; of compilation, persistence, the model provider, or Rust code generation.
;
; Abbreviations in source references
; OF = crates/cobordum-app/src/open_factory_service.rs
; RT = crates/cobordum-app/src/agent_runtime_service.rs
; DO = crates/cobordum-domain/src/open_factory.rs
; CL = crates/cobordum-cli/src/main.rs
; FS = crates/cobordum-adapters/src/factory_tree.rs
; Current and fixed queries refer to e119e3e and the revised workspace, respectively.
; In references to revised files, CP, GR and PR reside beside OF under
; open_factory_service/ as checkpoint.rs, grading.rs and provisioning.rs.
; SQL = crates/cobordum-adapters/src/storage_sql/factory_runs.rs
(set-logic ALL)

; OFS01. Baseline OF:557-580,1888-1928 only persists an interaction.
; RT:813-828 creates new IDs but no tool row. RT:1327-1344,1362-1453
; resumes only when it claims an existing tool row.
; Updated CP:361-383,397-507, SQL:68-125. Consider two attempts on the
; same paused snapshot. A transaction resolves the open interaction and
; increments the checkpoint revision together only if validated scope agents,
; gate and checkpoint still match. Model successful, serializable storage
; and a non-overflowing revision. A claim authorizes work, it does not
; guarantee completion or exactly-once effects across process failure.
(push)
(declare-const answer-valid Bool)
(declare-const has-tool-row Bool)
(declare-const paused Bool)
(declare-const gate-open Bool)
(declare-const agents-match Bool)
(declare-const same-run-gate Bool)
(declare-const revision Int)
(declare-const expected Int)
(declare-const retry Bool)
(assert (and (>= revision 0) (< revision 18446744073709551615)))
(define-fun current-continues () Bool (and answer-valid has-tool-row gate-open))
(define-fun can-claim ((is-paused Bool) (is-open Bool) (seen Int)) Bool
 (and answer-valid is-paused is-open agents-match same-run-gate (= expected seen)))
(define-fun won () Bool (can-claim paused gate-open revision))
(define-fun next-rev () Int (ite won (+ revision 1) revision))
(define-fun next-paused () Bool (and paused (not won)))
(define-fun next-open () Bool (and gate-open (not won)))
(define-fun again () Bool (and retry (can-claim next-paused next-open next-rev)))
(assert (not has-tool-row))
(echo "OFS01_current_answer_resolves_without_continuation sat")
(push)
(assert (and answer-valid gate-open (not current-continues)))
(check-sat)
(pop)
(echo "OFS01_fixed_retry_cannot_reclaim_same_gate unsat")
(push)
(assert (and won again))
(check-sat)
(pop)
(echo "OFS01_fixed_no_claim_with_changed_agent_or_stale_revision unsat")
(push)
(assert (and (or (not agents-match) (not same-run-gate) (distinct expected revision)) (or won again)))
(check-sat)
(pop)
(echo "OFS01_fixed_gate_and_paused_run_advance_together unsat")
(push)
(assert (and paused gate-open (or (distinct next-paused next-open)
                                (distinct next-open (= next-rev revision)))))
(check-sat)
(pop)
(echo "OFS01_control_valid_answer_and_retry sat")
(push)
(assert (and retry won (not again)))
(check-sat)
(pop)
(pop)

; OFS02. CL:3850-3853 suggests rerunning with an answer. OF:514-529,
; 557-580,611-615,1573-1642 starts with an empty ledger and a fresh root.
; A linear run pauses after a prefix of p stages, before suffix q. The replay
; follows the same branch. Updated CP:440-517 and OF:1282-1300 restore a checkpoint
; at p and continues from there, with no executable stage at the gate itself.
(push)
(declare-const p Int)
(declare-const q Int)
(assert (and (> p 0) (> q 0)))
(define-fun calls-after ((restart-at Int)) Int (+ p (- (+ p q) restart-at)))
(echo "OFS02_current_replay_repeats_completed_work sat")
(push)
(assert (and (= p 2) (= q 3) (> (calls-after 0) (+ p q))))
(check-sat)
(pop)
(echo "OFS02_fixed_resume_preserves_single_execution_count unsat")
(push)
(assert (distinct (calls-after p) (+ p q)))
(check-sat)
(pop)
(echo "OFS02_control_reference_prefix_and_suffix sat")
(push)
(assert (and (= p 2) (= q 3) (= (calls-after 0) 7) (= (calls-after p) 5)))
(check-sat)
(pop)
(pop)

; OFS03. Unattended benchmark first-option defaults and caller overrides.
; OF:826-833,1867-1873,3423-3439. Symbolic answer values are arbitrary Ints.
; 0 means no key, 1 means approve, 2 means reject. Even whitespace-only
; answers should shadow the default so that the normal pause logic can run.
(push)
(declare-const scoped Int)
(declare-const bare Int)
(declare-const generated Int)
(define-fun prefer ((a Int) (b Int)) Int (ite (= a 0) b a))
(define-fun current-answer () Int (prefer (prefer scoped generated) bare))
(define-fun fixed-answer () Int (prefer (prefer scoped bare) generated))
(define-fun wrong-priority ((a Int)) Bool
  (or (and (distinct scoped 0) (distinct a scoped))
      (and (= scoped 0) (distinct bare 0) (distinct a bare))
      (and (= scoped 0) (= bare 0) (distinct a generated))))
(echo "OFS03_current_generated_approval_beats_explicit_rejection sat")
(push)
(assert (and (= scoped 0) (= bare 2) (= generated 1)
             (= current-answer 1) (wrong-priority current-answer)))
(check-sat)
(pop)
(echo "OFS03_fixed_explicit_answers_precede_generated_defaults unsat")
(push)
(assert (wrong-priority fixed-answer))
(check-sat)
(pop)
(echo "OFS03_control_unattended_default sat")
(push)
(assert (and (= scoped 0) (= bare 0) (= generated 1) (= fixed-answer 1)))
(check-sat)
(pop)
(pop)

; OFS04. OF:2356-2469. The judge may be unavailable or return malformed
; output. Restrict to verdicts with explicit passed and bounded score,
; or failed requests. Updated GR:36-47,268-330 requires both fields and
; considers only whole-task scorers if no correctness judge is configured.
; Restrict to completed gradable runs with task-level scorers. Require a valid result
; from any explicitly configured correctness judge. Only a suite without
; such a judge may delegate to a nonempty set of matching scorer verdicts.
(push)
(declare-const configured Bool)
(declare-const valid-judge Bool)
(declare-const judge-pass Bool)
(declare-const has-scorers Bool)
(declare-const all-passed Bool)
(declare-const nonempty-output Bool)
(assert (=> valid-judge configured))
(define-fun current-pass () Bool
  (ite valid-judge judge-pass (ite has-scorers all-passed nonempty-output)))
(define-fun fixed-pass () Bool
  (ite configured (and valid-judge judge-pass) (and has-scorers all-passed)))
(define-fun no-evidence () Bool
  (and (not (and valid-judge judge-pass)) (not (and has-scorers all-passed))))
(echo "OFS04_current_judge_error_and_nonempty_failure_text_pass sat")
(push)
(assert (and configured (not valid-judge) (not has-scorers) nonempty-output no-evidence current-pass))
(check-sat)
(pop)
(echo "OFS04_fixed_no_pass_without_positive_evidence unsat")
(push)
(assert (and fixed-pass no-evidence))
(check-sat)
(pop)
(echo "OFS04_fixed_failed_required_judge_blocks_unrelated_scorers unsat")
(push)
(assert (and configured (or (not valid-judge) (not judge-pass)) fixed-pass))
(check-sat)
(pop)
(echo "OFS04_control_valid_judge_passes sat")
(push)
(assert (and configured valid-judge judge-pass fixed-pass))
(check-sat)
(pop)
(echo "OFS04_control_only_scorers_pass sat")
(push)
(assert (and (not configured) has-scorers all-passed fixed-pass))
(check-sat)
(pop)
(pop)

; OFS05. DO:5144-5175 admits a missing task list with no task files.
; OF:948-959 reports 1.0 pass_rate and 1.0 mean_score on 0 tasks.
; Characterize a perfect pass rate exactly via integer counts, ignoring
; floating-point rounding. Proposed behavior is no score when empty.
(push)
(declare-const total Int)
(declare-const passed Int)
(assert (and (>= total 0) (>= passed 0) (<= passed total)))
(define-fun current-perfect () Bool (or (= total 0) (and (> total 0) (= passed total))))
(define-fun fixed-perfect () Bool (and (> total 0) (= (- total passed) 0)))
(echo "OFS05_current_zero_task_perfect_result sat")
(push)
(assert (and current-perfect (= total 0)))
(check-sat)
(pop)
(echo "OFS05_fixed_perfect_requires_nonempty_and_no_failure unsat")
(push)
(assert (and fixed-perfect (or (= total 0) (< passed total))))
(check-sat)
(pop)
(echo "OFS05_control_perfect_nonempty_suite sat")
(push)
(assert (and fixed-perfect (= passed 2)))
(check-sat)
(pop)
(pop)

; OFS06. OF:3347-3377. A structured but unrecognized label falls through
; to word scanning of the whole response, including rationale. Restrict
; to the shipped spec scorer that lists pass before partial and fail.
; label 0 = unknown, 1 = pass, 2 = partial, 3 = fail. fixed-label=1
; requires a valid structured passing label under updated GR:50-73.
(push)
(declare-const label Int)
(declare-const pass-word Bool)
(declare-const partial-word Bool)
(declare-const fail-word Bool)
(assert (and (>= label 0) (<= label 3)))
(define-fun word-scan () Int (ite pass-word 1 (ite partial-word 2 (ite fail-word 3 0))))
(define-fun current-label () Int (ite (= label 0) word-scan label))
(define-fun fixed-label () Int (ite (and (<= 1 label) (<= label 3)) label (- 1)))
(echo "OFS06_current_invalid_label_rationale_contains_pass sat")
(push)
(assert (and (= label 0) pass-word (= current-label 1)))
(check-sat)
(pop)
(echo "OFS06_fixed_rationale_cannot_supply_a_verdict unsat")
(push)
(assert (or (and (= label 0) (> fixed-label 0)) (and (> label 0) (distinct label fixed-label))))
(check-sat)
(pop)
(echo "OFS06_control_valid_failure_with_pass_word sat")
(push)
(assert (and (= label 3) pass-word (= fixed-label 3)))
(check-sat)
(pop)
(pop)

; OFS07. RT:2105-2111,2264,7057-7099,7165-7248 charges worker calls.
; OF:2120-2126,2288-2290,2402-2404 invokes router, scorer, judge directly.
; Sum model for a successful sequence. All costs are nonnegative integers
; in the same billing unit, without overflow, retried charges or concurrency.
; The common invocation boundary GR:103-115 performs one usage upsert
; on every successful response and uses the resulting total at the next check.
(push)
(declare-const spent Int)
(declare-const limit Int)
(declare-const workers Int)
(declare-const routers Int)
(declare-const scorers Int)
(declare-const judges Int)
(assert (and (>= spent 0) (> limit 0) (>= workers 0) (>= routers 0) (>= scorers 0) (>= judges 0)))
(define-fun actual () Int (+ spent workers routers scorers judges))
(define-fun current-ledger () Int (+ spent workers))
(define-fun fixed-ledger () Int (+ (+ current-ledger routers) (+ judges scorers)))
(echo "OFS07_current_usage_ledger_lags_and_allows_next_call sat")
(push)
(assert (and (= workers 7) (= scorers 2) (= routers 0) (= judges 0) (= spent 0)
             (= limit 8) (< current-ledger limit) (>= actual limit)))
(check-sat)
(pop)
(echo "OFS07_fixed_single_accounting_boundary_conserves_usage unsat")
(push)
(assert (or (distinct fixed-ledger actual) (and (< fixed-ledger limit) (>= actual limit))))
(check-sat)
(pop)
(echo "OFS07_control_budget_has_headroom_for_mixed_workload sat")
(push)
(assert (and (> workers 0) (> scorers 0) (> routers 0) (> judges 0) (< fixed-ledger limit)))
(check-sat)
(pop)
(pop)

; OFS08. OF:1660-1719,1859-1936 versus DO:2098-2114. One executable leaf,
; no prior hook failure. stage=input exists, max is an explicit u32. A gate
; returns before the outgoing transition check. Proposed preflight checks
; existence and nonzero maximum before provisioning. This example does not
; redefine transitions as calls or impose a stricter positive transition cap.
(push)
(declare-const exists-stage Bool)
(declare-const cap Int)
(declare-const pauses Bool)
(assert (and (>= cap 0) (<= cap 4294967295)))
(define-fun invalid () Bool (or (= cap 0) (not exists-stage)))
(define-fun current-profile () Bool true)
(define-fun current-call () Bool exists-stage)
(define-fun current-reject () Bool (or (not exists-stage) (and (not pauses) (= cap 0))))
(define-fun fixed-profile () Bool (and exists-stage (> cap 0)))
(define-fun fixed-call () Bool (and fixed-profile exists-stage))
(define-fun fixed-pauses () Bool (and fixed-call pauses))
(echo "OFS08_current_zero_budget_call_and_pending_gate sat")
(push)
(assert (and (= cap 0) exists-stage pauses current-call (not current-reject)))
(check-sat)
(pop)
(echo "OFS08_current_unknown_stage_writes_profile_before_rejection sat")
(push)
(assert (and (not exists-stage) current-profile current-reject))
(check-sat)
(pop)
(echo "OFS08_fixed_bad_entry_request_cannot_write_or_invoke unsat")
(push)
(assert (and invalid (or fixed-profile fixed-call fixed-pauses)))
(check-sat)
(pop)
(echo "OFS08_control_valid_run_can_open_gate sat")
(push)
(assert (and (= cap 1) fixed-pauses))
(check-sat)
(pop)
(pop)

; OFS09. DO:53-54,1903-1916 declares cursor supported. OF:2987-3011,
; 3067-3124 accepts cursor event arrays, ignores command and returns Allow
; when no declarative decision or pattern matched. Model an applicable
; single strict hook with a syntactically valid command. Updated OF:997-1028,2415-2416 support
; check rejects commands. No command handler is available.
(push)
(declare-const cursor Bool)
(declare-const command Bool)
(declare-const ask Bool)
(declare-const deny Bool)
(define-fun current-allow () Bool (not (or ask deny)))
(define-fun fixed-allow () Bool
  (and current-allow (not command)))
(echo "OFS09_current_unsupported_strict_command_silently_allows sat")
(push)
(assert (and cursor command current-allow))
(check-sat)
(pop)
(echo "OFS09_fixed_unsupported_command_cannot_allow unsat")
(push)
(assert (and command fixed-allow))
(check-sat)
(pop)
(echo "OFS09_control_declarative_rule_without_a_match_allows sat")
(push)
(assert (and cursor (not command) fixed-allow))
(check-sat)
(pop)
(pop)

; OFS10. OF:1685-1705,1938-1946,2044-2062,2073-2120. An unanswered ask
; marks a leaf skipped. Ambiguous outgoing edges still call the scope
; worker when a provider exists. Same-worker scope is the concrete case.
; Updated OF:1509-1522,2689-2704 permits an exit or an unconditional
; ungated successor after denial. Neither decision invokes a model.
(push)
(declare-const denied Bool)
(declare-const same-worker Bool)
(declare-const needs-router Bool)
(declare-const provider-ready Bool)
(define-fun router-current () Bool (and needs-router provider-ready))
(define-fun router-fixed () Bool
  (and router-current (not denied)))
(define-fun invoked-denied-worker ((routed Bool)) Bool
  (and denied same-worker routed))
(echo "OFS10_current_skipped_worker_called_as_router sat")
(push)
(assert (invoked-denied-worker router-current))
(check-sat)
(pop)
(echo "OFS10_fixed_no_immediate_redispatch_to_skipped_worker unsat")
(push)
(assert (invoked-denied-worker router-fixed))
(check-sat)
(pop)
(echo "OFS10_control_authorized_scope_router_remains_reachable sat")
(push)
(assert (and (not denied) same-worker router-fixed))
(check-sat)
(pop)
(pop)

; OFS11. OF:1835-1856 records nested leaf results but no parent scope.
; OF:2183-2222 matches scorer targets only against record.stage.
; DO:8304-8309,9178-9192 accepts globally unique scope names. A scorer
; targets one nested scope. Updated OF:1500-1507, GR:144-162 records the first and
; one-past-last leaf position, without duplicating token usage in reports.
(push)
(declare-const before Int)
(declare-const during Int)
(declare-const after Int)
(declare-const i Int)
(assert (and (>= before 0) (> during 0) (>= after 0) (>= i 0) (< i (+ before during after))))
(define-fun current-selection () Bool false)
(define-fun fixed-selection () Bool (and (<= before i) (< i (+ before during))))
(define-fun belongs () Bool (and (>= (- i before) 0) (<= (- i before) (- during 1))))
(echo "OFS11_current_scope_scorer_omits_matching_leaf sat")
(push)
(assert (and (= before 2) (= during 2) (= after 1) belongs (not current-selection)))
(check-sat)
(pop)
(echo "OFS11_fixed_scope_span_has_no_unrelated_or_missing_leaves unsat")
(push)
(assert (distinct belongs fixed-selection))
(check-sat)
(pop)
(echo "OFS11_control_both_inside_and_outside_exist sat")
(push)
(assert (and fixed-selection (< 0 before) (< 0 after)))
(check-sat)
(pop)
(pop)

; OFS12. DO:4717-4725,9242 accepts percentage samplingRate.
; OF:2186-2189 rejects rates <= 0 but all positive rates run. Updated
; GR:15-17,166-173 draws a u32 per matched scorer. Multiplication by
; 100 is exact for all u32 values as binary64, scaling finite percentage
; inputs in [0,100] by a power of two is exact.
; This checks interval semantics, not randomness or distribution quality.
(push)
(declare-const rate Real)
(declare-const draw Int)
(assert (and (<= 0.0 rate) (<= rate 100.0) (<= 0 draw) (< draw 4294967296)))
(define-fun sample () Real (/ (* 100.0 (to_real draw)) 4294967296.0))
(define-fun current-selected () Bool (> rate 0.0))
(define-fun fixed-selected () Bool (< sample rate))
(echo "OFS12_current_one_percent_treated_as_full_sample sat")
(push)
(assert (and (= rate 1.0) (= draw 3865470566) current-selected (not fixed-selected)))
(check-sat)
(pop)
(echo "OFS12_fixed_zero_and_full_sampling_boundaries unsat")
(push)
(assert (or (and (= rate 0.0) fixed-selected) (and (= rate 100.0) (not fixed-selected))))
(check-sat)
(pop)
(echo "OFS12_fixed_sampling_monotone_in_rate unsat")
(push)
(declare-const higher Real)
(assert (and (<= rate higher) (<= higher 100.0) fixed-selected (>= sample higher)))
(check-sat)
(pop)
(echo "OFS12_control_interior_sample_selected sat")
(push)
(assert (and (> rate 0.0) (< rate 100.0) fixed-selected))
(check-sat)
(pop)
(pop)

; OFS13. FS:198-200,275-284 and CL:3619,3747,3940,4101. Restrict to a
; readable, bounded UTF-8 regular file under a non-.git directory in a
; successfully validated tree. Export requires a selected source and
; a compiler dependency, including implicit convention-based inputs.
; This assumes a correct dependency collector. It does not infer a file's
; sensitivity or prove that the declared inputs themselves are safe.
(push)
(declare-const remote Bool)
(declare-const selected-source Bool)
(declare-const referenced Bool)
(define-fun current-send () Bool remote)
(define-fun fixed-send () Bool
  (and remote selected-source referenced))
(echo "OFS13_current_incidental_text_file_exported sat")
(push)
(assert (and selected-source (not referenced) current-send))
(check-sat)
(pop)
(echo "OFS13_fixed_no_implicit_export_of_unselected_content unsat")
(push)
(assert (and (or (not selected-source) (not referenced)) fixed-send))
(check-sat)
(pop)
(echo "OFS13_control_required_file_exported sat")
(push)
(assert (and remote selected-source referenced fixed-send))
(check-sat)
(pop)
(pop)

; OFS14. OF:1860-1876,3233-3242,3294-3336. A gate when-expression can
; contain arbitrary nonempty text. Generic prose not covered by the special
; keywords, equality or underscore token rule becomes false even on an
; exact output match. Updated OF:1524-1555 requires an answer for prose
; it cannot evaluate, or a supported predicate that evaluates to true.
(push)
(declare-const supported Bool)
(declare-const matches Bool)
(declare-const answered Bool)
(declare-const unconditional-edge Bool)
(define-fun current-skip () Bool (not (and supported matches)))
(define-fun current-advance () Bool (and unconditional-edge (or current-skip answered)))
(define-fun fixed-advance () Bool
  (and unconditional-edge (or (and supported (not matches)) answered)))
(echo "OFS14_current_unknown_prose_condition_skips_required_gate sat")
(push)
(assert (and (not supported) matches (not answered) current-advance))
(check-sat)
(pop)
(echo "OFS14_fixed_unknown_and_unanswered_required_conditions_block unsat")
(push)
(assert (and fixed-advance (or (not supported) matches) (not answered)))
(check-sat)
(pop)
(echo "OFS14_control_proven_false_condition_can_skip_gate sat")
(push)
(assert (and supported (not matches) (not answered) fixed-advance))
(check-sat)
(pop)
(echo "OFS14_control_answered_prose_gate_can_advance sat")
(push)
(assert (and (not supported) answered fixed-advance))
(check-sat)
(pop)
(pop)

; OFS15. formal/proof_09_open_factory.smt2:176-215. The existing theorem's
; premises require a successor of strictly decreasing distance whenever
; distance > 0. They do not require distance 0 to identify end. The
; witness graph below satisfies all those premises despite no edge to end.
; This is a gap in THEOREM 9c, not a bug in the Rust BFS at DO:8362-8392,
; which correctly rejects this graph.
(push)
(declare-datatype Stage ((entry) (loop) (finish)))
(define-fun in-scope ((u Stage)) Bool (not (= u finish)))
(define-fun starts ((u Stage)) Bool (= u entry))
(define-fun edge ((u Stage) (v Stage)) Bool (and (in-scope u) (= v loop)))
(define-fun dist ((u Stage)) Int (ite (= u entry) 1 0))
(assert (not (in-scope finish)))
(assert (= (dist finish) 0))
(assert (forall ((t Stage)) (=> (starts t) (and (in-scope t) (not (= t finish))))))
(assert (forall ((u Stage) (v Stage))
  (=> (and (in-scope u) (edge u v)) (or (in-scope v) (= v finish)))))
(assert (forall ((u Stage))
  (=> (> (dist u) 0)
      (exists ((v Stage)) (and (edge u v) (= (dist v) (- (dist u) 1)))))))
(assert (starts entry))
(assert (>= (dist entry) 1))
(echo "OFS15_current_theorem_9c_premises_allow_no_path_to_end sat")
(assert (forall ((u Stage)) (not (edge u finish))))
(check-sat)
(pop)

; Stronger theorem. The rank may be -1 on unrelated nonterminating
; components. Nonnegative rank identifies a certified path, rank 0 identifies
; only end. All positive rank vertices have a successor one unit lower.
; The set R is an arbitrary successor-closed set containing a certified
; start. A counterexample to reachability is such a set excluding end.
; Among R's vertices with nonnegative rank there is a least rank, by
; well-ordering of the naturals (nonempty because start belongs to R).
; The least-rank witness is explicit to avoid solver-specific induction.
(push)
(declare-sort Vertex 0)
(declare-const chosen-start Vertex)
(declare-const end Vertex)
(declare-const least Vertex)
(declare-fun rank (Vertex) Int)
(declare-fun next (Vertex Vertex) Bool)
(declare-fun R (Vertex) Bool)
(assert (> (rank chosen-start) 0))
(assert (= (rank end) 0))
(assert (forall ((v Vertex)) (=> (= (rank v) 0) (= v end))))
(assert (forall ((v Vertex)) (=> (> (rank v) 0)
  (exists ((w Vertex)) (and (next v w) (= (rank w) (- (rank v) 1)))))))
(assert (R chosen-start))
(assert (forall ((v Vertex) (w Vertex)) (=> (and (R v) (next v w)) (R w))))
(assert (and (R least) (>= (rank least) 0)))
(assert (forall ((v Vertex)) (=> (and (R v) (>= (rank v) 0))
                            (>= (rank v) (rank least)))))
(echo "OFS15_fixed_every_successor_closed_set_containing_certified_start_contains_end unsat")
(push)
(assert (not (R end)))
(check-sat)
(pop)
(echo "OFS15_control_valid_path_with_disconnected_loop sat")
(push)
(declare-const middle Vertex)
(declare-const separate Vertex)
(assert (and (= (rank chosen-start) 2) (= (rank middle) 1)
             (next chosen-start middle) (next middle end) (not (next chosen-start end))
             (= (rank separate) (- 1)) (next separate separate)
             (not (R separate)) (R end)))
(check-sat)
(pop)
(pop)

; OFS16. OF:518,864,1290-1295 and crates/cobordum-adapters/src/clock.rs:19-20.
; UUIDv7 begins with a 48-bit millisecond time. The first 8 hexadecimal
; characters preserve only the upper 32 time bits. For the same project,
; factory and worker prefix, this loses all within-bucket distinctions.
; Model UUIDs by an injective pair of timestamp and a remaining discriminator,
; with a precondition that two profile IDs are distinct (PR:197-205). No randomness assumption.
(push)
(declare-const t1 Int)
(declare-const t2 Int)
(declare-const r1 Int)
(declare-const r2 Int)
(assert (and (<= 0 t1) (< t1 281474976710656) (<= 0 t2) (< t2 281474976710656)))
(assert (or (distinct t1 t2) (distinct r1 r2)))
(define-fun current-equal () Bool (= (div t1 65536) (div t2 65536)))
(declare-datatype NameKey ((Key (time-part Int) (rest Int))))
(define-fun fixed-equal () Bool (= (Key t1 r1) (Key t2 r2)))
(echo "OFS16_current_two_distinct_runs_share_profile_name sat")
(push)
(assert (and (= t2 (+ t1 1)) (distinct r1 r2) current-equal))
(check-sat)
(pop)
(echo "OFS16_fixed_full_profile_key_distinguishes_distinct_profiles unsat")
(push)
(assert fixed-equal)
(check-sat)
(pop)
(echo "OFS16_control_same_millisecond_distinct_runs sat")
(push)
(assert (and (= t1 t2) current-equal (not fixed-equal)))
(check-sat)
(pop)
(pop)

; OFS17. DO:6572-6605 serializes the compiled manifest. OF:3041-3049
; obtains policy text separately at runtime. Model canonical input tuples
; only. Different policy contents are different symbolic values. No digest
; function is modelled. Restrict to one already resolved repository hook.
(push)
(declare-sort Configuration 0)
(declare-datatype Policy ((Permit) (Block)))
(declare-datatype Snapshot ((Complete (cfg Configuration) (rule Policy))))
(declare-const c1 Configuration)
(declare-const c2 Configuration)
(declare-const h1 Policy)
(declare-const h2 Policy)
(define-fun current-same-input () Bool (= c1 c2))
(define-fun fixed-same-input () Bool (= (Complete c1 h1) (Complete c2 h2)))
(echo "OFS17_current_same_canonical_input_can_execute_different_rules sat")
(push)
(assert (and current-same-input (= h1 Permit) (= h2 Block)))
(check-sat)
(pop)
(echo "OFS17_fixed_complete_snapshot_binds_resolved_rule unsat")
(push)
(assert (and fixed-same-input (or (distinct c1 c2) (distinct h1 h2))))
(check-sat)
(pop)
(echo "OFS17_control_identical_snapshot_is_stable sat")
(push)
(assert (and (= c1 c2) (= h1 h2) fixed-same-input))
(check-sat)
(pop)
(pop)

; OFS18. Baseline OF:1860-1880 reads a supplied answer on each visit.
; Updated OF:1524-1556 and CP:73-79,276-283,465-481. Two visits to one
; scoped gate may be separated by a pause elsewhere. Assume lossless
; serialization of consumed keys and no new answer at the second visit.
(push)
(declare-const supplied Bool)
(declare-const first-open Bool)
(declare-const second-open Bool)
(declare-const previously-used Bool)
(define-fun reused-on-second-visit () Bool (and supplied first-open second-open))
(define-fun use-once ((opens Bool) (used Bool)) Bool
  (and supplied opens (not used)))
(define-fun first-use () Bool (use-once first-open previously-used))
(define-fun next-used () Bool (or previously-used first-use))
(define-fun second-use () Bool (use-once second-open next-used))
(echo "OFS18_current_revised_plan_reuses_old_decision sat")
(push)
(assert (and reused-on-second-visit (not previously-used)))
(check-sat)
(pop)
(echo "OFS18_fixed_scoped_answer_cannot_authorize_twice unsat")
(push)
(assert (or (and first-use second-use)
            (and previously-used (or first-use second-use))))
(check-sat)
(pop)
(echo "OFS18_control_skipped_first_visit_preserves_answer sat")
(push)
(assert (and (not first-open) second-use))
(check-sat)
(pop)
(pop)

; OFS19. Baseline OF:1685-1760,1830-1860,2356-2469 lacks a final stop
; check. Updated OF:2674-2687, CP:644-671, GR:7-13,269-290. Consider
; one final leaf with all earlier leaves valid, no later gate, a positive
; available grader, and no transport error. A positive pass requires
; a completed usable worker response even when the grader would approve.
(push)
(declare-const denied Bool)
(declare-const paused Bool)
(declare-const end-turn Bool)
(declare-const has-text Bool)
(declare-const positive-grade Bool)
(define-fun old-pass () Bool (and positive-grade has-text))
(define-fun accepted-turn () Bool (or paused (and end-turn has-text)))
(define-fun completed () Bool (and (not paused) (or denied accepted-turn)))
(define-fun graded () Bool (and completed (not denied) has-text positive-grade))
(echo "OFS19_current_nonfinal_response_can_pass sat")
(push)
(assert (and (not denied) (not paused) (not end-turn) old-pass))
(check-sat)
(pop)
(echo "OFS19_fixed_incomplete_denied_or_empty_is_ungradable unsat")
(push)
(assert (and graded (or denied paused (not end-turn) (not has-text))))
(check-sat)
(pop)
(echo "OFS19_control_completed_leaf_can_pass sat")
(push)
(assert graded)
(check-sat)
(pop)
(pop)

; OFS20. Baseline CL:3850-3853 permits a rerun with a fresh budget
; (OF:514-529). Consider a caller restarting at the gated stage and an
; earlier prefix that used p transitions. For updated CP:449-481,
; OF:1590-1594 and DO:2111-2130, n is the effective transition bound.
; Only successful outgoing edges count, including transitions to end.
; For q attempted edges, the contiguous sequence p+1,...,p+q all fit iff
; p+q <= n. A stage can run before its outgoing edge is checked.
(push)
(declare-const p Int)
(declare-const q Int)
(declare-const n Int)
(assert (and (> p 0) (<= p n) (<= n 128) (> q 0)))
(define-fun replay-admits () Bool (<= q n))
(define-fun all-admitted () Bool
  (forall ((k Int)) (=> (and (<= 0 k) (< k q)) (< (+ p k) n))))
(echo "OFS20_current_new_run_can_reset_transition_budget sat")
(push)
(assert (and (= p 1) (= n 1) (= q 1) replay-admits (> (+ p q) n)))
(check-sat)
(pop)
(echo "OFS20_fixed_resume_preserves_transition_bound unsat")
(push)
(assert (distinct all-admitted (<= (+ p q) n)))
(check-sat)
(pop)
(echo "OFS20_control_last_permitted_transition_is_reachable sat")
(push)
(assert (and (= n 128) (= (+ p q) n) all-admitted))
(check-sat)
(pop)
(pop)

; OFS21. Baseline OF:1132-1200 upserts by unqualified name.
; Updated PR:139-185,233-251. Model one generated slug, one possible
; existing resource, serial provisioning and a stable skill listing
; throughout the check/write interval. A same-name skill is either reused
; unchanged or rejected. No assumptions about how names are generated.
(push)
(declare-const original-name-exists Bool)
(declare-const generated-name-exists Bool)
(declare-const owned-by-project Bool)
(declare-const same-content Bool)
(define-fun old-overwrite () Bool (and original-name-exists (not same-content)))
(define-fun conflict () Bool
  (and generated-name-exists (not (and owned-by-project same-content))))
(define-fun reused () Bool (and generated-name-exists (not conflict)))
(define-fun writes () Bool (and (not conflict) (not reused)))
(echo "OFS21_current_shared_name_can_replace_user_skill sat")
(push)
(assert (and owned-by-project old-overwrite))
(check-sat)
(pop)
(echo "OFS21_fixed_existing_slug_cannot_trigger_an_upsert unsat")
(push)
(assert (and generated-name-exists writes))
(check-sat)
(pop)
(echo "OFS21_fixed_cannot_reuse_different_or_granted_content unsat")
(push)
(assert (and reused (or (not owned-by-project) (not same-content))))
(check-sat)
(pop)
(echo "OFS21_control_identical_project_skill_reused sat")
(push)
(assert reused)
(check-sat)
(pop)
(echo "OFS21_control_missing_generated_skill_written sat")
(push)
(assert (and original-name-exists writes))
(check-sat)
(pop)
(pop)
