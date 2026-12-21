; =============================================================================
; Proof 06: Cobordum Context Compaction Boundary Planner
; =============================================================================
; Verifies:
;   (6a) Cumulative Continuity: start == prior_summarized_through + 1, and
;        consecutive compaction plans have zero gaps and zero overlaps.
;   (6b) Verbatim Opening Protection: When opening_requires_verbatim = true,
;        no valid compaction plan summarizes opening_seq (end < opening_seq),
;        including after atomic-group boundary snapping.
;   (6c) Atomic Group Preservation:
;        - Single atomic (tool_call, tool_result) group is never split:
;          !(atomic_group_start <= end < atomic_group_end).
;        - Universal disjoint-groups theorem: for ANY collection of pairwise
;          disjoint atomic (tool_call, tool_result) groups, snapping `end`
;          back before a straddled group never splits ANY group in the trace
;          and preserves verbatim opening protection.
; =============================================================================

(set-logic ALL)

; -----------------------------------------------------------------------------
; 1. Compaction Boundary Planner Specification (Single Atomic Group)
; -----------------------------------------------------------------------------
(define-fun min_int ((a Int) (b Int)) Int
  (ite (<= a b) a b)
)

; Step 1: Compute start boundary from prior_summarized_through
(define-fun plan_start ((prior_summarized_through Int)) Int
  (+ prior_summarized_through 1)
)

; Step 2: Apply verbatim opening cap to raw target end
(define-fun apply_opening_cap
    ((raw_end Int) (opening_seq Int) (opening_requires_verbatim Bool)) Int
  (ite opening_requires_verbatim
       (min_int raw_end (- opening_seq 1))
       raw_end)
)

; Predicate: does candidate `end` split atomic group [g_start, g_end]?
; A split occurs iff g_start <= end < g_end (group starts inside summarized prefix
; but finishes outside it).
(define-fun splits_group ((end_seq Int) (g_start Int) (g_end Int)) Bool
  (and (<= g_start end_seq) (< end_seq g_end))
)

; Step 3: Snap end boundary backward to g_start - 1 if it would split [g_start, g_end]
(define-fun apply_atomic_snap ((capped_end Int) (g_start Int) (g_end Int)) Int
  (ite (splits_group capped_end g_start g_end)
       (- g_start 1)
       capped_end)
)

; Complete single-group boundary planner relation
(define-fun valid_compaction_plan
    ((prior_summarized_through Int)
     (raw_end Int)
     (latest_seq Int)
     (opening_seq Int)
     (opening_requires_verbatim Bool)
     (atomic_group_start Int)
     (atomic_group_end Int)
     (start_seq Int)
     (end_seq Int)) Bool
  (and
    (>= prior_summarized_through 0)
    (<= raw_end latest_seq)
    (< atomic_group_start atomic_group_end)
    (= start_seq (plan_start prior_summarized_through))
    (= end_seq
       (apply_atomic_snap
         (apply_opening_cap raw_end opening_seq opening_requires_verbatim)
         atomic_group_start
         atomic_group_end))
    ; A compaction plan is emitted only when the resulting span is non-empty
    (<= start_seq end_seq)
  )
)

; =============================================================================
; THEOREM 6a-1: Cumulative Continuity (Single Plan)
; Every valid compaction plan strictly satisfies start == prior_summarized_through + 1.
; =============================================================================
(echo "THEOREM 6a_cumulative_continuity: Every valid compaction plan satisfies start == prior_summarized_through + 1")
(push)
(declare-const prior Int)
(declare-const raw_end Int)
(declare-const latest_seq Int)
(declare-const opening_seq Int)
(declare-const opening_verbatim Bool)
(declare-const g_start Int)
(declare-const g_end Int)
(declare-const start_seq Int)
(declare-const end_seq Int)
(assert (valid_compaction_plan
          prior raw_end latest_seq opening_seq opening_verbatim
          g_start g_end start_seq end_seq))
; Negated continuity: start != prior + 1 or end < start
(assert (or (not (= start_seq (+ prior 1)))
            (< end_seq start_seq)))
(check-sat)
(pop)

; =============================================================================
; THEOREM 6a-2: Consecutive Compaction Zero-Gap & Zero-Overlap
; When compaction plan 2 runs after plan 1 (with prior_2 = end_1), plan 2
; begins immediately after plan 1 with zero gap and zero overlap, and strictly
; advances the summarized watermark (end_2 > end_1).
; =============================================================================
(echo "THEOREM 6a_consecutive_no_gap_no_overlap: Consecutive compaction plans have zero gap, zero overlap, and strictly advance")
(push)
(declare-const prior1 Int)
(declare-const raw1 Int) (declare-const latest1 Int)
(declare-const open1 Int) (declare-const verb1 Bool)
(declare-const gs1 Int) (declare-const ge1 Int)
(declare-const start1 Int) (declare-const end1 Int)

(declare-const raw2 Int) (declare-const latest2 Int)
(declare-const open2 Int) (declare-const verb2 Bool)
(declare-const gs2 Int) (declare-const ge2 Int)
(declare-const start2 Int) (declare-const end2 Int)

(assert (valid_compaction_plan prior1 raw1 latest1 open1 verb1 gs1 ge1 start1 end1))
(assert (valid_compaction_plan end1 raw2 latest2 open2 verb2 gs2 ge2 start2 end2))

; Negated continuity across rounds: gap, overlap, or non-advancing watermark
(assert (or (not (= start2 (+ end1 1)))
            (<= start2 end1)
            (<= end2 end1)))
(check-sat)
(pop)

; =============================================================================
; THEOREM 6b: Verbatim Opening Protection
; When opening_requires_verbatim = true, no valid compaction plan summarizes
; opening_seq (end < opening_seq always holds, even after atomic snapping).
; =============================================================================
(echo "THEOREM 6b_verbatim_opening_protection: When opening_requires_verbatim=true, end < opening_seq always holds")
(push)
(declare-const prior Int)
(declare-const raw_end Int)
(declare-const latest_seq Int)
(declare-const opening_seq Int)
(declare-const g_start Int)
(declare-const g_end Int)
(declare-const start_seq Int)
(declare-const end_seq Int)
(assert (valid_compaction_plan
          prior raw_end latest_seq opening_seq true
          g_start g_end start_seq end_seq))
; Negated verbatim protection: plan reaches or passes opening_seq
(assert (>= end_seq opening_seq))
(check-sat)
(pop)

; =============================================================================
; THEOREM 6c-1: Atomic Group Preservation (Single Group)
; No valid compaction plan splits an atomic (tool_call, tool_result) group:
; !(atomic_group_start <= end < atomic_group_end).
; =============================================================================
(echo "THEOREM 6c_atomic_group_single: No valid compaction plan splits an atomic (tool_call, tool_result) group")
(push)
(declare-const prior Int)
(declare-const raw_end Int)
(declare-const latest_seq Int)
(declare-const opening_seq Int)
(declare-const opening_verbatim Bool)
(declare-const atomic_group_start Int)
(declare-const atomic_group_end Int)
(declare-const start_seq Int)
(declare-const end_seq Int)
(assert (valid_compaction_plan
          prior raw_end latest_seq opening_seq opening_verbatim
          atomic_group_start atomic_group_end start_seq end_seq))
; Negated atomic preservation: end falls strictly inside [atomic_group_start, atomic_group_end)
(assert (splits_group end_seq atomic_group_start atomic_group_end))
(check-sat)
(pop)

; =============================================================================
; THEOREM 6c-2: Universal Disjoint Atomic Groups Preservation
; For ANY collection of pairwise disjoint atomic (tool_call, tool_result) groups,
; if the planner snaps `end` back before whichever group straddles `capped_end`
; (or keeps `capped_end` if none straddles), then NO group in the entire trace
; is split AND verbatim opening protection is preserved!
; =============================================================================
(echo "THEOREM 6c_atomic_groups_universal_disjoint: Snapping before a straddled group preserves ALL disjoint atomic groups and verbatim opening")
(push)
(declare-sort GroupId 0)
(declare-fun grp_start (GroupId) Int)
(declare-fun grp_end (GroupId) Int)

; Well-formedness: every atomic group spans at least 2 messages (call -> result)
(assert (forall ((g GroupId)) (< (grp_start g) (grp_end g))))

; Pairwise disjointness of atomic tool batches
(assert (forall ((g1 GroupId) (g2 GroupId))
  (=> (not (= g1 g2))
      (or (< (grp_end g1) (grp_start g2))
          (< (grp_end g2) (grp_start g1))))))

(declare-const raw_end Int)
(declare-const opening_seq Int)
(declare-const opening_verbatim Bool)
(declare-const capped_end Int)
(declare-const final_end Int)

(assert (= capped_end (apply_opening_cap raw_end opening_seq opening_verbatim)))

; Multi-group planner snapping rule:
; Either some group g_hit straddles capped_end and final_end snaps to grp_start(g_hit) - 1,
; OR no group straddles capped_end and final_end = capped_end.
(assert (or
  (exists ((g_hit GroupId))
    (and (splits_group capped_end (grp_start g_hit) (grp_end g_hit))
         (= final_end (- (grp_start g_hit) 1))))
  (and (forall ((g GroupId)) (not (splits_group capped_end (grp_start g) (grp_end g))))
       (= final_end capped_end))
))

; Negated universal safety:
; Either SOME group g_bad is split by final_end, OR verbatim opening protection is violated
(declare-const g_bad GroupId)
(assert (or
  (splits_group final_end (grp_start g_bad) (grp_end g_bad))
  (and opening_verbatim (>= final_end opening_seq))
))
(check-sat)
(pop)
