; =============================================================================
; Proof 01: Cobordum Agent Execution State Machine & SelectNext Priority Scheduler
; =============================================================================
; Verifies:
;   (1a) Determinism & Totality of SelectNext priority relation
;   (1b) Inductive Mutual Exclusion: pending_tool_output vs pending_output_limit
;   (1c) Priority Dominance: Incomplete ToolBatch preempts Steering & Model 1..7
;   (1d) Crash-Recovery Non-Reexecution of completed / lease-reaped tool calls
;   (1e) Monotonic stop_sequence & permanent exclusion of canceled tool batches
; =============================================================================

(set-logic ALL)

; -----------------------------------------------------------------------------
; 1. WorkKind and AgentExecutionState
; -----------------------------------------------------------------------------
(declare-datatypes ((WorkKind 0)) (
  (
    (WorkArchived)
    (WorkToolBatch)
    (WorkSteering)
    (WorkModelC1_ToolOutput)
    (WorkModelC2_OutputLimit)
    (WorkModelC3_InitialPrompt)
    (WorkModelC4_SteeringReply)
    (WorkModelC5_QueuedReply)
    (WorkModelC6_Compaction)
    (WorkModelC7_Resume)
    (WorkQueuedInput)
    (WorkIdle)
  )
))

(declare-datatypes ((AgentExecutionState 0)) (
  (
    (mk-state
      (st_archived Bool)
      (st_has_incomplete_batch Bool)
      (st_batch_seq Int)
      (st_stop_sequence Int)
      (st_latest_seq Int)
      (st_has_steering_input Bool)
      (st_pending_tool_output Bool)
      (st_pending_output_limit Bool)
      (st_pending_initial_prompt Bool)
      (st_pending_steering_reply Bool)
      (st_pending_queued_reply Bool)
      (st_pending_compaction Bool)
      (st_pending_resume Bool)
      (st_has_queued_input Bool)
    )
  )
))

; Active incomplete tool batch predicate:
; A tool batch is only eligible if it has not been overtaken by stop_sequence.
(define-fun active_incomplete_batch ((s AgentExecutionState)) Bool
  (and (st_has_incomplete_batch s)
       (<= (st_stop_sequence s) (st_batch_seq s)))
)

(define-fun any_model_candidate ((s AgentExecutionState)) Bool
  (or (st_pending_tool_output s)
      (st_pending_output_limit s)
      (st_pending_initial_prompt s)
      (st_pending_steering_reply s)
      (st_pending_queued_reply s)
      (st_pending_compaction s)
      (st_pending_resume s))
)

(define-fun is_model_work ((w WorkKind)) Bool
  (or (= w WorkModelC1_ToolOutput)
      (= w WorkModelC2_OutputLimit)
      (= w WorkModelC3_InitialPrompt)
      (= w WorkModelC4_SteeringReply)
      (= w WorkModelC5_QueuedReply)
      (= w WorkModelC6_Compaction)
      (= w WorkModelC7_Resume))
)

; Relational specification of SelectNext priority hierarchy:
; Archived > Incomplete ToolBatch > Steering Input > Model Candidates 1..7 > Queued Input > Idle
(define-fun select_next_rel ((s AgentExecutionState) (w WorkKind)) Bool
  (or
    ; Priority 1: Archived
    (and (= w WorkArchived)
         (st_archived s))

    ; Priority 2: Active Incomplete ToolBatch
    (and (= w WorkToolBatch)
         (not (st_archived s))
         (active_incomplete_batch s))

    ; Priority 3: Steering Input admission
    (and (= w WorkSteering)
         (not (st_archived s))
         (not (active_incomplete_batch s))
         (st_has_steering_input s))

    ; Priority 4.1: Model Candidate 1 (pending_tool_output)
    (and (= w WorkModelC1_ToolOutput)
         (not (st_archived s))
         (not (active_incomplete_batch s))
         (not (st_has_steering_input s))
         (st_pending_tool_output s))

    ; Priority 4.2: Model Candidate 2 (pending_output_limit)
    (and (= w WorkModelC2_OutputLimit)
         (not (st_archived s))
         (not (active_incomplete_batch s))
         (not (st_has_steering_input s))
         (not (st_pending_tool_output s))
         (st_pending_output_limit s))

    ; Priority 4.3: Model Candidate 3 (pending_initial_prompt)
    (and (= w WorkModelC3_InitialPrompt)
         (not (st_archived s))
         (not (active_incomplete_batch s))
         (not (st_has_steering_input s))
         (not (st_pending_tool_output s))
         (not (st_pending_output_limit s))
         (st_pending_initial_prompt s))

    ; Priority 4.4: Model Candidate 4 (pending_steering_reply)
    (and (= w WorkModelC4_SteeringReply)
         (not (st_archived s))
         (not (active_incomplete_batch s))
         (not (st_has_steering_input s))
         (not (st_pending_tool_output s))
         (not (st_pending_output_limit s))
         (not (st_pending_initial_prompt s))
         (st_pending_steering_reply s))

    ; Priority 4.5: Model Candidate 5 (pending_queued_reply)
    (and (= w WorkModelC5_QueuedReply)
         (not (st_archived s))
         (not (active_incomplete_batch s))
         (not (st_has_steering_input s))
         (not (st_pending_tool_output s))
         (not (st_pending_output_limit s))
         (not (st_pending_initial_prompt s))
         (not (st_pending_steering_reply s))
         (st_pending_queued_reply s))

    ; Priority 4.6: Model Candidate 6 (pending_compaction)
    (and (= w WorkModelC6_Compaction)
         (not (st_archived s))
         (not (active_incomplete_batch s))
         (not (st_has_steering_input s))
         (not (st_pending_tool_output s))
         (not (st_pending_output_limit s))
         (not (st_pending_initial_prompt s))
         (not (st_pending_steering_reply s))
         (not (st_pending_queued_reply s))
         (st_pending_compaction s))

    ; Priority 4.7: Model Candidate 7 (pending_resume)
    (and (= w WorkModelC7_Resume)
         (not (st_archived s))
         (not (active_incomplete_batch s))
         (not (st_has_steering_input s))
         (not (st_pending_tool_output s))
         (not (st_pending_output_limit s))
         (not (st_pending_initial_prompt s))
         (not (st_pending_steering_reply s))
         (not (st_pending_queued_reply s))
         (not (st_pending_compaction s))
         (st_pending_resume s))

    ; Priority 5: Queued Input admission
    (and (= w WorkQueuedInput)
         (not (st_archived s))
         (not (active_incomplete_batch s))
         (not (st_has_steering_input s))
         (not (any_model_candidate s))
         (st_has_queued_input s))

    ; Priority 6: Idle
    (and (= w WorkIdle)
         (not (st_archived s))
         (not (active_incomplete_batch s))
         (not (st_has_steering_input s))
         (not (any_model_candidate s))
         (not (st_has_queued_input s)))
  )
)

; -----------------------------------------------------------------------------
; 2. Agent Execution State Machine Transitions
; -----------------------------------------------------------------------------
(declare-datatypes ((StateEvent 0)) (
  (
    (EvModelToolCalls)
    (EvModelOutputLimit)
    (EvToolBatchFinished)
    (EvModelFinalText)
    (EvAdmitSteering)
    (EvAdmitQueued)
    (EvCancel)
    (EvArchive)
    (EvRequestCompaction)
    (EvRequestResume)
  )
))

(define-fun init_state ((s AgentExecutionState)) Bool
  (and (= (st_archived s) false)
       (= (st_has_incomplete_batch s) false)
       (= (st_batch_seq s) 0)
       (= (st_stop_sequence s) 0)
       (= (st_latest_seq s) 1)
       (= (st_has_steering_input s) false)
       (= (st_pending_tool_output s) false)
       (= (st_pending_output_limit s) false)
       (= (st_pending_initial_prompt s) true)
       (= (st_pending_steering_reply s) false)
       (= (st_pending_queued_reply s) false)
       (= (st_pending_compaction s) false)
       (= (st_pending_resume s) false)
       (= (st_has_queued_input s) false))
)

(define-fun mutual_excl_inv ((s AgentExecutionState)) Bool
  (not (and (st_pending_tool_output s) (st_pending_output_limit s)))
)

(define-fun seq_ordering_inv ((s AgentExecutionState)) Bool
  (and (>= (st_stop_sequence s) 0)
       (>= (st_batch_seq s) 0)
       (>= (st_latest_seq s) (st_batch_seq s)))
)

(define-fun state_step ((s AgentExecutionState) (ev StateEvent) (s2 AgentExecutionState)) Bool
  (and
    ; Stop sequence is never decremented in any valid transition; each event specifies exact update.
    (or
      ; Model emitted tool calls -> starts an incomplete batch, clears both pending flags
      (and (= ev EvModelToolCalls)
           (not (st_archived s))
           (= (st_archived s2) false)
           (= (st_has_incomplete_batch s2) true)
           (= (st_batch_seq s2) (+ (st_latest_seq s) 1))
           (= (st_latest_seq s2) (+ (st_latest_seq s) 1))
           (= (st_stop_sequence s2) (st_stop_sequence s))
           (= (st_pending_tool_output s2) false)
           (= (st_pending_output_limit s2) false))

      ; Model hit output token limit -> sets pending_output_limit, clears pending_tool_output
      (and (= ev EvModelOutputLimit)
           (not (st_archived s))
           (= (st_archived s2) false)
           (= (st_has_incomplete_batch s2) false)
           (= (st_batch_seq s2) (st_batch_seq s))
           (= (st_latest_seq s2) (+ (st_latest_seq s) 1))
           (= (st_stop_sequence s2) (st_stop_sequence s))
           (= (st_pending_tool_output s2) false)
           (= (st_pending_output_limit s2) true))

      ; Incomplete tool batch completed -> sets pending_tool_output, clears pending_output_limit
      (and (= ev EvToolBatchFinished)
           (not (st_archived s))
           (active_incomplete_batch s)
           (= (st_archived s2) false)
           (= (st_has_incomplete_batch s2) false)
           (= (st_batch_seq s2) (st_batch_seq s))
           (= (st_latest_seq s2) (+ (st_latest_seq s) 1))
           (= (st_stop_sequence s2) (st_stop_sequence s))
           (= (st_pending_tool_output s2) true)
           (= (st_pending_output_limit s2) false))

      ; Model returned final text -> clears both pending_tool_output and pending_output_limit
      (and (= ev EvModelFinalText)
           (not (st_archived s))
           (= (st_archived s2) false)
           (= (st_has_incomplete_batch s2) (st_has_incomplete_batch s))
           (= (st_batch_seq s2) (st_batch_seq s))
           (= (st_latest_seq s2) (+ (st_latest_seq s) 1))
           (= (st_stop_sequence s2) (st_stop_sequence s))
           (= (st_pending_tool_output s2) false)
           (= (st_pending_output_limit s2) false))

      ; Steering input admitted -> preserves mutual exclusion flags
      (and (= ev EvAdmitSteering)
           (not (st_archived s))
           (st_has_steering_input s)
           (= (st_archived s2) false)
           (= (st_has_incomplete_batch s2) (st_has_incomplete_batch s))
           (= (st_batch_seq s2) (st_batch_seq s))
           (= (st_latest_seq s2) (+ (st_latest_seq s) 1))
           (= (st_stop_sequence s2) (st_stop_sequence s))
           (= (st_has_steering_input s2) false)
           (= (st_pending_steering_reply s2) true)
           (= (st_pending_tool_output s2) (st_pending_tool_output s))
           (= (st_pending_output_limit s2) (st_pending_output_limit s)))

      ; Queued input admitted -> preserves mutual exclusion flags
      (and (= ev EvAdmitQueued)
           (not (st_archived s))
           (st_has_queued_input s)
           (= (st_archived s2) false)
           (= (st_has_incomplete_batch s2) (st_has_incomplete_batch s))
           (= (st_batch_seq s2) (st_batch_seq s))
           (= (st_latest_seq s2) (+ (st_latest_seq s) 1))
           (= (st_stop_sequence s2) (st_stop_sequence s))
           (= (st_has_queued_input s2) false)
           (= (st_pending_queued_reply s2) true)
           (= (st_pending_tool_output s2) (st_pending_tool_output s))
           (= (st_pending_output_limit s2) (st_pending_output_limit s)))

      ; Cancel -> strictly advances stop_sequence past max(stop_sequence, latest_seq, batch_seq)
      (and (= ev EvCancel)
           (not (st_archived s))
           (= (st_archived s2) false)
           (= (st_has_incomplete_batch s2) (st_has_incomplete_batch s))
           (= (st_batch_seq s2) (st_batch_seq s))
           (> (st_stop_sequence s2) (st_stop_sequence s))
           (> (st_stop_sequence s2) (st_latest_seq s))
           (> (st_stop_sequence s2) (st_batch_seq s))
           (= (st_latest_seq s2) (st_stop_sequence s2))
           (= (st_pending_tool_output s2) false)
           (= (st_pending_output_limit s2) false))

      ; Archive -> terminal archived state
      (and (= ev EvArchive)
           (= (st_archived s2) true)
           (= (st_has_incomplete_batch s2) (st_has_incomplete_batch s))
           (= (st_batch_seq s2) (st_batch_seq s))
           (= (st_latest_seq s2) (st_latest_seq s))
           (= (st_stop_sequence s2) (st_stop_sequence s))
           (= (st_pending_tool_output s2) (st_pending_tool_output s))
           (= (st_pending_output_limit s2) (st_pending_output_limit s)))

      ; Compaction requested -> preserves mutual exclusion flags
      (and (= ev EvRequestCompaction)
           (not (st_archived s))
           (= (st_archived s2) false)
           (= (st_has_incomplete_batch s2) (st_has_incomplete_batch s))
           (= (st_batch_seq s2) (st_batch_seq s))
           (= (st_latest_seq s2) (st_latest_seq s))
           (= (st_stop_sequence s2) (st_stop_sequence s))
           (= (st_pending_compaction s2) true)
           (= (st_pending_tool_output s2) (st_pending_tool_output s))
           (= (st_pending_output_limit s2) (st_pending_output_limit s)))

      ; Resume requested -> preserves mutual exclusion flags
      (and (= ev EvRequestResume)
           (not (st_archived s))
           (= (st_archived s2) false)
           (= (st_has_incomplete_batch s2) (st_has_incomplete_batch s))
           (= (st_batch_seq s2) (st_batch_seq s))
           (= (st_latest_seq s2) (st_latest_seq s))
           (= (st_stop_sequence s2) (st_stop_sequence s))
           (= (st_pending_resume s2) true)
           (= (st_pending_tool_output s2) (st_pending_tool_output s))
           (= (st_pending_output_limit s2) (st_pending_output_limit s)))
    )
  )
)

; -----------------------------------------------------------------------------
; 3. Tool Call Lifecycle & Crash-Recovery Model
; -----------------------------------------------------------------------------
(declare-datatypes ((ToolCallState 0)) (
  (
    (TcPendingPermission)
    (TcReady)
    (TcRunning)
    (TcSucceeded)
    (TcFailed)
    (TcDenied)
    (TcCanceled)
    (TcInterruptedAfterReap)
  )
))

(declare-datatypes ((ToolCallEvent 0)) (
  (
    (TeApprove)
    (TeDeny)
    (TeClaimLease)
    (TeCompleteSuccess)
    (TeCompleteFailure)
    (TeCancel)
    (TeLeaseReap)
    (TeCrashRecover)
  )
))

(define-fun is_terminal_or_reaped ((tc ToolCallState)) Bool
  (or (= tc TcSucceeded)
      (= tc TcFailed)
      (= tc TcDenied)
      (= tc TcCanceled)
      (= tc TcInterruptedAfterReap))
)

(define-fun is_executable_state ((tc ToolCallState)) Bool
  (or (= tc TcReady)
      (= tc TcRunning))
)

(define-fun tool_step ((tc ToolCallState) (ev ToolCallEvent) (tc2 ToolCallState)) Bool
  (or
    ; Approval transitions PendingPermission -> Ready
    (and (= ev TeApprove) (= tc TcPendingPermission) (= tc2 TcReady))
    ; Denial transitions PendingPermission -> Denied
    (and (= ev TeDeny) (= tc TcPendingPermission) (= tc2 TcDenied))
    ; Lease claim transitions Ready -> Running
    (and (= ev TeClaimLease) (= tc TcReady) (= tc2 TcRunning))
    ; Completion transitions Running -> Succeeded / Failed
    (and (= ev TeCompleteSuccess) (= tc TcRunning) (= tc2 TcSucceeded))
    (and (= ev TeCompleteFailure) (= tc TcRunning) (= tc2 TcFailed))
    ; Cancellation from non-terminal states -> Canceled
    (and (= ev TeCancel)
         (or (= tc TcPendingPermission) (= tc TcReady) (= tc TcRunning))
         (= tc2 TcCanceled))
    ; Lease reap after worker crash/timeout: Running -> InterruptedAfterReap (never Ready!)
    (and (= ev TeLeaseReap) (= tc TcRunning) (= tc2 TcInterruptedAfterReap))
    ; Crash recovery scan: non-terminal Ready stays Ready; Running transitions to InterruptedAfterReap;
    ; terminal or already-reaped states strictly remain unchanged (absorbing).
    (and (= ev TeCrashRecover) (= tc TcPendingPermission) (= tc2 TcPendingPermission))
    (and (= ev TeCrashRecover) (= tc TcReady) (= tc2 TcReady))
    (and (= ev TeCrashRecover) (= tc TcRunning) (= tc2 TcInterruptedAfterReap))
    (and (= ev TeCrashRecover) (is_terminal_or_reaped tc) (= tc2 tc))
  )
)

; =============================================================================
; THEOREM 1a-1: Determinism of SelectNext
; Identical state views can NEVER yield two distinct WorkKinds.
; =============================================================================
(echo "THEOREM 1a_determinism: SelectNext is deterministic (identical views never yield distinct WorkKinds)")
(push)
(declare-const s1 AgentExecutionState)
(declare-const s2 AgentExecutionState)
(declare-const w1 WorkKind)
(declare-const w2 WorkKind)
(assert (= s1 s2))
(assert (select_next_rel s1 w1))
(assert (select_next_rel s2 w2))
; Negated safety property: distinct WorkKinds selected
(assert (not (= w1 w2)))
(check-sat)
(pop)

; =============================================================================
; THEOREM 1a-2: Totality of SelectNext
; Every state view selects at least one WorkKind (no scheduler deadlock).
; =============================================================================
(echo "THEOREM 1a_totality: SelectNext is total (every state view maps to a WorkKind)")
(push)
(declare-const s AgentExecutionState)
; Negated totality: no WorkKind is selected
(assert (not (or
  (select_next_rel s WorkArchived)
  (select_next_rel s WorkToolBatch)
  (select_next_rel s WorkSteering)
  (select_next_rel s WorkModelC1_ToolOutput)
  (select_next_rel s WorkModelC2_OutputLimit)
  (select_next_rel s WorkModelC3_InitialPrompt)
  (select_next_rel s WorkModelC4_SteeringReply)
  (select_next_rel s WorkModelC5_QueuedReply)
  (select_next_rel s WorkModelC6_Compaction)
  (select_next_rel s WorkModelC7_Resume)
  (select_next_rel s WorkQueuedInput)
  (select_next_rel s WorkIdle))))
(check-sat)
(pop)

; =============================================================================
; THEOREM 1b-1: Mutual Exclusion Base Case
; Initial state never has both pending_tool_output and pending_output_limit.
; =============================================================================
(echo "THEOREM 1b_mutual_exclusion_base: Initial state satisfies !(pending_tool_output && pending_output_limit)")
(push)
(declare-const s0 AgentExecutionState)
(assert (init_state s0))
(assert (not (mutual_excl_inv s0)))
(check-sat)
(pop)

; =============================================================================
; THEOREM 1b-2: Mutual Exclusion Inductive Step
; Every valid state transition preserves !(pending_tool_output && pending_output_limit).
; =============================================================================
(echo "THEOREM 1b_mutual_exclusion_inductive: All state transitions preserve !(pending_tool_output && pending_output_limit)")
(push)
(declare-const s AgentExecutionState)
(declare-const s2 AgentExecutionState)
(declare-const ev StateEvent)
(assert (mutual_excl_inv s))
(assert (state_step s ev s2))
; Negated safety property: successor violates mutual exclusion
(assert (not (mutual_excl_inv s2)))
(check-sat)
(pop)

; =============================================================================
; THEOREM 1c: Priority Dominance of Incomplete ToolBatch
; When !archived and an incomplete tool batch exists with stop_sequence <= batch_seq,
; neither Steering admission nor any Model call (candidates 1..7) can be selected.
; =============================================================================
(echo "THEOREM 1c_priority_dominance: Active incomplete ToolBatch preempts Steering and all Model candidates 1..7")
(push)
(declare-const s AgentExecutionState)
(declare-const w WorkKind)
(assert (not (st_archived s)))
(assert (st_has_incomplete_batch s))
(assert (<= (st_stop_sequence s) (st_batch_seq s)))
(assert (select_next_rel s w))
; Negated safety property: Steering or any Model candidate is selected
(assert (or (= w WorkSteering) (is_model_work w)))
(check-sat)
(pop)

; =============================================================================
; THEOREM 1d: Crash-Recovery Non-Reexecution (Inductive + Safety)
; A tool call in terminal completed (succeeded/failed/denied/canceled) or
; interrupted-after-lease-reap state can NEVER transition back to ready or running,
; and remains permanently within terminal/reaped states across arbitrary recovery steps.
; =============================================================================
(echo "THEOREM 1d_crash_recovery_non_reexecution: Completed or lease-reaped tool calls can never return to ready or running")
(push)
(declare-const tc0 ToolCallState)
(declare-const tc1 ToolCallState)
(declare-const ev1 ToolCallEvent)
(assert (is_terminal_or_reaped tc0))
(assert (tool_step tc0 ev1 tc1))
; Negated safety + inductive closure: either transitions to ready/running OR escapes terminal/reaped set
(assert (or (is_executable_state tc1)
            (not (is_terminal_or_reaped tc1))))
(check-sat)
(pop)

; =============================================================================
; THEOREM 1e-1: Monotonic stop_sequence
; Every state transition preserves stop_sequence(s') >= stop_sequence(s).
; =============================================================================
(echo "THEOREM 1e_stop_sequence_monotonic: stop_sequence is monotonically non-decreasing across all transitions")
(push)
(declare-const s AgentExecutionState)
(declare-const s2 AgentExecutionState)
(declare-const ev StateEvent)
(assert (seq_ordering_inv s))
(assert (state_step s ev s2))
; Negated monotonicity
(assert (< (st_stop_sequence s2) (st_stop_sequence s)))
(check-sat)
(pop)

; =============================================================================
; THEOREM 1e-2: Canceled Batch Never Reselected
; After EvCancel advances stop_sequence > batch_seq, the canceled batch is never
; selected again (neither immediately nor after any subsequent transition keeping batch_seq).
; =============================================================================
(echo "THEOREM 1e_canceled_batch_never_reselected: After EvCancel advances stop_sequence > batch_seq, canceled batch is never selected")
(push)
(declare-const s0 AgentExecutionState)
(declare-const s1 AgentExecutionState)
(declare-const s2 AgentExecutionState)
(declare-const ev_later StateEvent)
(declare-const canceled_batch_seq Int)
(assert (seq_ordering_inv s0))
(assert (= (st_batch_seq s0) canceled_batch_seq))
; Cancellation occurs
(assert (state_step s0 EvCancel s1))
; Optional arbitrary later transition that does not start a new batch
(assert (or (= s2 s1)
            (and (state_step s1 ev_later s2)
                 (= (st_batch_seq s2) canceled_batch_seq))))
; Negated safety property: SelectNext selects the canceled tool batch
(assert (select_next_rel s2 WorkToolBatch))
(check-sat)
(pop)
