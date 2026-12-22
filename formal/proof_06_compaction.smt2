; Proof 06. compaction.rs::plan_compaction and validate_compaction_plan.
; A group [lo, hi] is a closed interval. A cut AFTER lo through hi-1
; separates its endpoints. This applies to the prior cut as well as the new
; one. Callers must supply the intervals to protect, including open calls.
(set-logic ALL)
(define-fun max-seq () Int 9223372036854775807)
(define-fun max-tokens () Int 18446744073709551615)
(declare-datatype Group ((Interval (lo Int) (hi Int))))
(declare-datatype Scope ((Window (prior Int) (opening Int) (verbatim Bool) (focus Group))))
(define-fun splits ((g Group) (cut Int)) Bool (<= (lo g) cut (- (hi g) 1)))
(define-fun prior-ok ((p Int) (g Group)) Bool
  (and (<= 0 p) (< p max-seq) (<= (lo g) (hi g)) (not (splits g p))))
(define-fun start ((s Scope)) Int (+ (prior s) 1))
(define-fun valid ((s Scope) (first Int) (last Int)) Bool
  (and (prior-ok (prior s) (focus s))
       (= first (start s)) (<= first last max-seq)
       (=> (verbatim s) (< last (opening s)))
       (not (splits (focus s) last))))

; Pick one arbitrary group as focus. blocked means some OTHER group would
; be split. For an empty list use [0,0], which never blocks any boundary.
; The proof permits blocked to vary freely per event, so it also covers
; shared starts, overlaps, nesting, and groups ending at i64::MAX.
(declare-datatype Best ((NoneYet) (Pick (last-seq Int) (distance Int))))
(define-fun gap ((count Int) (target Int)) Int
  (ite (< count target) (- target count) (- count target)))
(define-fun consider ((s Scope) (old Best) (event Int) (safe Bool) (blocked Bool)
                      (cumulative Int) (target Int)) Best
  (let ((d (gap cumulative target)))
    (ite (and (>= event (start s)) safe
              (not (and (verbatim s) (>= event (opening s))))
              (not (splits (focus s) event)) (not blocked)
              (or (= old NoneYet) (< d (distance old))))
         (Pick event d) old)))
(define-fun invariant ((s Scope) (best Best)) Bool
  (or (= best NoneYet)
      (and (valid s (start s) (last-seq best)) (<= 0 (distance best) max-tokens))))

; Finite adapter for the Rust probe. Three events, two groups, any flags
; and costs. -1 denotes rejection. Only unsummarized costs enter the checked
; total. Unsafe events still contribute tokens to the prefix distance.
(define-fun plan-three ((s Scope) (other Group)
                        (a Int) (b Int) (c Int) (sa Bool) (sb Bool) (sc Bool)
                        (retain Int)) Int
  (let ((x (ite (<= (start s) 1) a 0)))
  (let ((y (+ x (ite (<= (start s) 2) b 0))))
  (let ((z (+ y (ite (<= (start s) 3) c 0))))
  (let ((target (ite (> z retain) (- z retain) 0)))
  (let ((one (consider s NoneYet 1 sa (splits other 1) x target)))
  (let ((two (consider s one 2 sb (splits other 2) y target)))
  (let ((best (consider s two 3 sc (splits other 3) z target)))
    (ite (and (prior-ok (prior s) (focus s)) (prior-ok (prior s) other)
              (<= z max-tokens) (distinct best NoneYet))
         (last-seq best) (- 1))))))))))

(echo "THEOREM 6a_cumulative_continuity: Every valid plan starts at the next representable sequence and advances")
(push)
(declare-const s Scope)
(declare-const first Int)
(declare-const last Int)
(assert (valid s first last))
(assert (or (distinct first (+ (prior s) 1))
            (not (<= 1 first last max-seq))
            (<= last (prior s))))
(check-sat)
(pop)

(echo "THEOREM 6a_consecutive_no_gap_no_overlap: Consecutive plans neither skip, repeat nor wrap a sequence")
(push)
(declare-const a Scope)
(declare-const b Scope)
(declare-const x Int)
(declare-const y Int)
(declare-const z Int)
(declare-const w Int)
(assert (valid a x y))
(assert (= (prior b) y))
(assert (valid b z w))
(assert (or (distinct z (+ y 1)) (<= z y) (<= w y) (>= y max-seq)))
(check-sat)
(pop)

(echo "THEOREM 6b_verbatim_opening_protection: Scanning any event preserves the protected opening cutoff")
(push)
(declare-const s Scope)
(declare-const old Best)
(declare-const next Best)
(declare-const event Int)
(declare-const safe Bool)
(declare-const blocked Bool)
(declare-const cumulative Int)
(declare-const target Int)
(assert (verbatim s))
(assert (or (= old NoneYet) (< (last-seq old) (opening s))))
(assert (= next (consider s old event safe blocked cumulative target)))
(assert (and (distinct next NoneYet) (>= (last-seq next) (opening s))))
(check-sat)
(pop)

(echo "THEOREM 6c_atomic_group_single: Neither edge of an accepted interval may split an atomic group")
(push)
(declare-const s Scope)
(declare-const first Int)
(declare-const last Int)
(assert (valid s first last))
(assert (or (and (< (lo (focus s)) first) (<= first (hi (focus s))))
            (and (<= (lo (focus s)) last) (< last (hi (focus s))))))
(check-sat)
(pop)

; Historical ID retained. No disjointness hypothesis is needed. This is a
; base case and inductive step for each focus interval, for arbitrary-length
; scans. Any accepted prefix total is at most the checked u64 grand total.
; The chosen member minimizes distance, breaking ties in input order.
(echo "THEOREM 6c_atomic_groups_universal_disjoint: Every scan step preserves all groups and keeps the first nearest safe prefix")
(push)
(declare-const s Scope)
(declare-const old Best)
(declare-const next Best)
(declare-const event Int)
(declare-const safe Bool)
(declare-const blocked Bool)
(declare-const previous Int)
(declare-const added Int)
(declare-const total Int)
(declare-const target Int)
(define-fun cumulative () Int (+ previous added))
(define-fun cost () Int (abs (- cumulative target)))
(define-fun admissible () Bool
  (and safe (not blocked) (valid s (start s) event)))
(assert (prior-ok (prior s) (focus s)))
(assert (<= event max-seq))
(assert (and (<= 0 previous) (<= 0 added) (<= cumulative total max-tokens) (<= 0 target total)))
(assert (invariant s old))
(assert (= next (consider s old event safe blocked cumulative target)))
(assert (or (not (invariant s NoneYet))
            (not (invariant s next))
            (and (not admissible) (distinct next old))
            (and admissible
                 (or (= next NoneYet)
                     (> (distance next) cost)
                     (and (distinct old NoneYet)
                          (or (> (distance next) (distance old))
                              (and (= (distance old) cost) (distinct next old))))
                     (and (distinct next old) (distinct next (Pick event cost)))))))
(check-sat)
(pop)
