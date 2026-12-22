; Proof 01. execution.rs::select_next, select_model_candidate and ToolCallState.
; Project a validated ExecutionView onto the fields read during selection.
; Opening lists are empty/nonempty. Dates are ordered integer instants.
; The async worker has separate queue, lease and interaction rules. The
; event relation below is a specification of head updates, not a SQL trace.
(set-logic ALL)

(declare-datatype Turn ((NoTurn) (TurnAt (first-opening Int) (first-content Int)
                                        (semantic Int) (turn-open Bool))))
(declare-datatype ContextState ((Started) (Succeeded) (Failed) (Canceled)))
(declare-datatype Recovery ((NoRecovery) (Retry) (Compact) (ReduceCompactionSource)))
(declare-datatype Context ((NoContext) (ContextAt (ctx-seq Int) (ctx-open Bool)
                                (state ContextState) (recovery Recovery) (retry-at Int))))
(declare-datatype Ref ((NoRef) (RefAt (seq Int) (opened Bool))))
(declare-datatype Batch ((NoBatch)
                         (Incomplete (pending-seq Int) (runnable Bool))
                         (Finished (done-seq Int) (batch-open Bool) (done-at Int))))
(declare-datatype Head ((Heads (stop Int) (batch Batch) (limit Ref))))
(declare-datatype View ((ViewOf (archived Bool) (head Head)
                             (max-normal Int) (max-context Int) (turn Turn)
                             (normal Context) (compaction Context)
                             (config Ref) (checkpoint Ref) (steering Bool) (queued Bool))))

; This is one validate_view condition. The remaining shape checks are
; preconditions on the real views used by examples/proof_cases/execution.rs.
(define-fun exclusive ((h Head)) Bool
  (or (= (batch h) NoBatch) (= (limit h) NoRef)))
(define-fun active-batch ((h Head)) Bool
  (and ((_ is Incomplete) (batch h)) (<= (stop h) (pending-seq (batch h)))))
(define-fun fresh-ref ((v View) (r Ref)) Bool
  (and (distinct r NoRef) (opened r) (> (seq r) (max-normal v))
       (<= (stop (head v)) (seq r))))
; In Rust, or() comes before filter(). A present but ineligible compaction
; context shadows the normal context, including a pending normal retry.
(define-fun preferred ((v View)) Context
  (ite (= (compaction v) NoContext) (normal v) (compaction v)))
(define-fun governs ((h Head) (c Context)) Bool
  (and (distinct c NoContext) (<= (stop h) (ctx-seq c))
       (or (= (state c) Started)
           (and (= (state c) Failed) (distinct (recovery c) NoRecovery)))))

(declare-datatype Task ((Archive) (ToolBatch) (Steering)
                        (Initial) (RetryModel) (Semantic) (Config) (Tools) (OutputLimit)
                        (Checkpoint) (Queued) (Idle)))
(define-fun eligible ((v View) (t Task)) Bool
  (let ((h (head v)) (u (turn v)) (c (preferred v)) (b (batch (head v))))
    (or (and (= t Archive) (archived v))
        (and (= t ToolBatch) (active-batch h))
        (and (= t Steering) (steering v))
        (and (distinct u NoTurn)
             (or (and (= t Initial) (< (max-context v) (first-opening u))
                      (<= (stop h) (first-opening u)) (turn-open u))
                 (and (= t RetryModel) (governs h c) (<= (semantic u) (ctx-seq c))
                      (= (state c) Failed) (= (recovery c) Retry) (ctx-open c))
                 (and (= t Semantic) (governs h c) (> (semantic u) (ctx-seq c)) (ctx-open c))
                 (and (= t Config) (fresh-ref v (config v)) (> (first-content u) 0)
                      (>= (seq (config v)) (first-content u)))
                 (and (= t Tools) ((_ is Finished) b) (<= (stop h) (done-seq b)) (batch-open b))
                 (and (= t OutputLimit) (fresh-ref v (limit h)))
                 (and (= t Checkpoint) (fresh-ref v (checkpoint v)))))
        (and (= t Queued) (queued v))
        (= t Idle))))

; Relational specification. An independently ordered executable version
; below must return a witness for every input, including conflicting flags.
(define-fun rank ((t Task)) Int
  (match t ((Archive 0) (ToolBatch 1) (Steering 2)
            (Initial 3) (RetryModel 4) (Semantic 5) (Config 6) (Tools 7)
            (OutputLimit 8) (Checkpoint 9) (Queued 10) (Idle 11))))
(define-fun selected ((v View) (t Task)) Bool
  (and (eligible v t)
       (forall ((other Task)) (=> (eligible v other) (<= (rank t) (rank other))))))
(define-fun winner ((v View)) Task
  (ite (eligible v Archive) Archive
  (ite (eligible v ToolBatch) ToolBatch
  (ite (eligible v Steering) Steering
  (ite (eligible v Initial) Initial
  (ite (eligible v RetryModel) RetryModel
  (ite (eligible v Semantic) Semantic
  (ite (eligible v Config) Config
  (ite (eligible v Tools) Tools
  (ite (eligible v OutputLimit) OutputLimit
  (ite (eligible v Checkpoint) Checkpoint
  (ite (eligible v Queued) Queued Idle))))))))))))

; A blocked tool batch and a future model deadline still hold priority.
; Return all fields of SelectionResult, including the logical ready time.
(declare-datatype Time ((NoTime) (At (instant Int))))
(declare-datatype ModelKind ((Start) (Resume) (Continue)))
(declare-datatype Work ((NoWork) (Tool) (AdmitAllSteering) (AdmitOneQueued)
                         (Model (origin Task) (kind ModelKind) (ready-at Int))))
(declare-datatype Wait ((NoWait) (WaitIdle) (WaitBatch) (WaitDeadline) (WaitArchived)))
(declare-datatype Result ((Select (work Work) (wait Wait) (incomplete Bool)
                                  (continuable Bool) (logical-ready Time))))
(define-fun dispatch ((v View) (t Task) (now Int)) Result
  (ite (= t Archive) (Select NoWork WaitArchived false false NoTime)
  (ite (= t ToolBatch)
       (ite (runnable (batch (head v)))
            (Select Tool NoWait true true (At now))
            (Select NoWork WaitBatch true true NoTime))
  (ite (= t Steering) (Select AdmitAllSteering NoWait false false (At now))
  (ite (= t Queued) (Select AdmitOneQueued NoWait false false (At now))
  (ite (= t Idle) (Select NoWork WaitIdle false false NoTime)
       (let ((at (ite (= t RetryModel) (retry-at (preferred v))
                 (ite (= t Tools) (done-at (batch (head v))) now)))
             (k (ite (= t RetryModel) Resume
                (ite (or (= t Tools) (= t OutputLimit)) Continue Start))))
         (ite (> at now)
              (Select NoWork WaitDeadline false true (At at))
              (Select (Model t k at) NoWait false true (At at))))))))))
(define-fun select-next ((v View) (now Int)) Result (dispatch v (winner v) now))

; Head changes. Fresh event numbers are assumed to come from an increasing
; sequence allocator. No integer wraparound or progress at i64::MAX is assumed.
; Unrelated events and observations may stutter. A canceled batch may remain
; observable, so exclusion must follow from stop, even without deleting it.
(define-fun batch-seq ((b Batch)) Int
  (ite (= b NoBatch) 0 (ite ((_ is Incomplete) b) (pending-seq b) (done-seq b))))
(define-fun in-range ((n Int)) Bool (<= 0 n 9223372036854775807))
(define-fun ordered ((h Head)) Bool
  (and (in-range (stop h)) (in-range (batch-seq (batch h)))
       (=> (distinct (limit h) NoRef) (in-range (seq (limit h))))))
(define-fun fresh ((h Head) (n Int)) Bool
  (and (in-range n) (> n (stop h)) (> n (batch-seq (batch h)))
       (or (= (limit h) NoRef) (> n (seq (limit h))))))
(declare-datatype Event ((Calls (calls-seq Int) (can-run Bool))
                         (HitLimit (limit-seq Int) (limit-open Bool))
                         (FinishBatch (finished-open Bool) (finished-at Int))
                         (FinalText) (Cancel (stop-at Int)) (Other)))
(define-fun initial ((h Head)) Bool (= h (Heads 0 NoBatch NoRef)))
(define-fun step ((h Head) (e Event) (n Head)) Bool
  (or (and ((_ is Calls) e) (fresh h (calls-seq e))
           (= n (Heads (stop h) (Incomplete (calls-seq e) (can-run e)) NoRef)))
      (and ((_ is HitLimit) e) (fresh h (limit-seq e))
           (= n (Heads (stop h) NoBatch (RefAt (limit-seq e) (limit-open e)))))
      (and ((_ is FinishBatch) e) (active-batch h)
           (= n (Heads (stop h)
                       (Finished (pending-seq (batch h)) (finished-open e) (finished-at e))
                       (limit h))))
      (and (= e FinalText) (= n (Heads (stop h) NoBatch NoRef)))
      (and ((_ is Cancel) e) (fresh h (stop-at e))
           (= n (Heads (stop-at e) (batch h) NoRef)))
      (and (= e Other) (= n h))))

; execution.rs::ToolCallState. Succeeded, Failed, Denied and Canceled are
; outcomes on Completed. Reaping here means a successful interruption write,
; not merely seeing an expired lease. A rejected update leaves the row alone.
(declare-datatype ToolState ((TcAwaitingAuthorization) (TcAwaitingPermission)
                            (TcReady) (TcRunning) (TcWaiting) (TcCompleted)))
(define-fun terminal ((s ToolState)) Bool (= s TcCompleted))
(define-fun can-transition ((s ToolState) (n ToolState)) Bool
  (or (and (= s TcAwaitingAuthorization)
           (or (= n TcAwaitingPermission) (= n TcReady) (= n TcCompleted)))
      (and (= s TcAwaitingPermission) (or (= n TcReady) (= n TcCompleted)))
      (and (= s TcReady) (or (= n TcRunning) (= n TcCompleted)))
      (and (= s TcRunning) (or (= n TcWaiting) (= n TcCompleted)))
      (and (= s TcWaiting) (= n TcCompleted))))
(define-fun interrupt ((s ToolState)) ToolState (ite (= s TcRunning) TcCompleted s))

(echo "THEOREM 1a_determinism: Equal views and clocks cannot choose distinct tasks or results")
(push)
(declare-const v View)
(declare-const t Task)
(declare-const u Task)
(declare-const now Int)
(assert (selected v t))
(assert (selected v u))
(assert (or (distinct t u) (distinct (dispatch v t now) (dispatch v u now))))
(check-sat)
(pop)

(echo "THEOREM 1a_totality: The executable selector always witnesses the priority relation")
(push)
(declare-const v View)
(assert (not (selected v (winner v))))
(check-sat)
(pop)

(echo "THEOREM 1b_mutual_exclusion_base: Initial heads are in range and exclude simultaneous batch and output limit")
(push)
(declare-const h Head)
(assert (initial h))
(assert (not (and (ordered h) (exclusive h))))
(check-sat)
(pop)

(echo "THEOREM 1b_mutual_exclusion_inductive: Every head update preserves batch and output-limit exclusion")
(push)
(declare-const h Head)
(declare-const n Head)
(declare-const e Event)
(assert (exclusive h))
(assert (step h e n))
(assert (not (exclusive n)))
(check-sat)
(pop)

(echo "THEOREM 1c_priority_dominance: An active incomplete batch must run or wait ahead of steering, model and queue")
(push)
(declare-const v View)
(declare-const now Int)
(assert (not (archived v)))
(assert (active-batch (head v)))
(assert (or (distinct (winner v) ToolBatch)
            (distinct (select-next v now)
                      (ite (runnable (batch (head v)))
                           (Select Tool NoWait true true (At now))
                           (Select NoWork WaitBatch true true NoTime)))))
(check-sat)
(pop)

(echo "THEOREM 1d_crash_recovery_non_reexecution: A committed interruption is terminal and no completed call admits another transition")
(push)
(declare-const s ToolState)
(declare-const target ToolState)
(assert (or (= s TcRunning) (terminal s)))
(assert (or (and (= s TcRunning) (not (can-transition s (interrupt s))))
            (not (terminal (interrupt s)))
            (can-transition (interrupt s) target)))
(check-sat)
(pop)

(echo "THEOREM 1e_stop_sequence_monotonic: Every update preserves the sequence bounds and never decreases stop")
(push)
(declare-const h Head)
(declare-const n Head)
(declare-const e Event)
(assert (ordered h))
(assert (step h e n))
(assert (or (not (ordered n)) (< (stop n) (stop h))))
(check-sat)
(pop)

; Base: cancellation establishes id < stop. Step: start with ANY later
; head satisfying this inequality, including after a replacement batch.
; Other represents immediate observation. Neither an incomplete batch nor
; a completed-tools continuation may be selected with the canceled ID.
(echo "THEOREM 1e_canceled_batch_never_reselected: Cancellation establishes an inductive cutoff on both tool dispatch and continuation")
(push)
(declare-const old Head)
(declare-const canceled Head)
(declare-const cutoff Int)
(declare-const id Int)
(declare-const later Head)
(declare-const e Event)
(declare-const v View)
(assert (ordered old))
(assert (active-batch old))
(assert (= id (batch-seq (batch old))))
(assert (step old (Cancel cutoff) canceled))
(assert (ordered later))
(assert (< id (stop later)))
(assert (step later e (head v)))
(assert (or (>= id (stop canceled))
            (>= id (stop (head v)))
            (and (= id (batch-seq (batch (head v))))
                 (or (= (winner v) ToolBatch) (= (winner v) Tools)))))
(check-sat)
(pop)
