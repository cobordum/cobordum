; Executable abstractions of process admission, reporting and daemon leases.
; Scope: one process, machine, controller and action. Public IDs have exact
; equality and fresh IDs never repeat. A successful conditional SQL commit
; serializes exact snapshots and all replacements, including receipts.
; No liveness, arbitrary provider behavior, or delivery after socket I/O is
; assumed or proved. Test the Rust bindings separately in process_contract.
(set-logic ALL)
(declare-datatype Destination ((Reject) (Host) (Daemon)))
(declare-const explicit-target Bool)
(declare-const parsed Bool)
(declare-const configured Bool)
(declare-const allow-host Bool)
(declare-const granted Bool)
(declare-const online Bool)
(declare-const connected Bool)
(define-fun remote () Bool (or explicit-target configured))
(define-fun routed () Destination
  (ite (and explicit-target (not parsed)) Reject
    (ite remote (ite (and granted online connected) Daemon Reject)
      (ite allow-host Host Reject))))
(push)
(assert (and allow-host explicit-target parsed (not connected)))
; The old run_command host branch depended on allow-host alone.
(assert (= (ite allow-host Host Reject) Host))
(echo "DA01_old_offline_explicit_target_host_witness sat")
(check-sat)
(pop)
(push)
(assert (or (and (= routed Host) (or remote (not allow-host)))
            (and (= routed Daemon) (or (not remote) (not granted) (not online) (not connected)))
            (and explicit-target (not parsed) (distinct routed Reject))))
(echo "DA01_no_target_fallback_or_dispatch_without_grant_and_session unsat")
(check-sat)
(pop)
(push)
(assert (and configured (not explicit-target) (= routed Daemon)))
(echo "DA01_control_implicit_unique_online_daemon sat")
(check-sat)
(pop)

; machine::ProcessState::admits, exhaustively compared in Rust (7x7).
(declare-datatype Proc ((Queued) (Starting) (Running) (Exited) (Failed) (Killed) (Unknown)))
(define-fun live ((s Proc)) Bool (or (= s Queued) (= s Starting) (= s Running)))
(define-fun admits ((s Proc) (t Proc)) Bool
  (or (= s Queued) (and (= s Starting) (distinct t Queued))
      (and (= s Running) (distinct t Queued) (distinct t Starting))))
(declare-const p Proc)
(declare-const q Proc)
(declare-const r Proc)
(push)
(assert (and (admits p q) (or (not (live p))
  (and (distinct p q) (admits q p))
  (and (admits q r) (not (admits p r))))))
(echo "DA02_inductive_no_reopening_regression_or_transitive_bypass unsat")
(check-sat)
(pop)
(push)
(assert (and (= p Queued) (= q Running) (= r Exited) (admits p q) (admits q r)))
(echo "DA02_control_accepted_then_exited sat")
(check-sat)
(pop)

; runtime_id equality is a necessary projection of exact pointer equality.
; Process receipt keys are scoped to this process. A legacy unbound process
; may receive its first report from the current runtime, then becomes bound.
(declare-const socket Int)
(declare-const snapshot Int)
(declare-const active Int)
(declare-const owner Int)
(declare-const bound Bool)
(declare-const tenant-matches Bool)
(declare-const receipts (Array Int Bool))
(declare-const report Int)
(define-fun commit ((head Int) (seen (Array Int Bool))) Bool
  (and (= socket snapshot) (= snapshot head) tenant-matches
    (or (not bound) (= owner socket)) (admits p q) (not (select seen report))))
(push)
(assert (and (= socket snapshot) (distinct active snapshot) (admits p q) tenant-matches))
(echo "DA03_split_check_then_write_stale_session_witness sat")
(check-sat)
(pop)
(push)
(assert (commit active receipts))
(assert (or (distinct socket active) (not tenant-matches)
            (and bound (distinct owner active))
            (commit active (store receipts report true))))
(echo "DA03_atomic_pointer_fence_owner_and_insert_once_receipt unsat")
(check-sat)
(pop)
(push)
(assert (and bound (= p Running) (= q Running) (commit active receipts)))
(echo "DA03_control_first_output_frame sat")
(check-sat)
(pop)

; Control completion writes the action record. Only separate process reports
; or session loss/expiry change the process. A stop request alone is no exit.
(declare-const action-ack Bool)
(declare-const lost Bool)
(declare-const has-report Bool)
(declare-const has-code Bool)
(define-fun finished () Proc
  (ite (and has-report (admits p q) (or (distinct q Exited) has-code)) q
    (ite (and lost (live p)) Unknown p)))
(push)
(assert (and action-ack (live p)
  (or (and (= finished Killed) (or (not has-report) (distinct q Killed)))
      (and (= finished Exited) (or (not has-report) (not has-code)))
      (and (not has-report) (not lost) (distinct finished p)))))
(echo "DA04_action_ack_never_establishes_a_process_outcome unsat")
(check-sat)
(pop)
(push)
(assert (and action-ack (not has-report) lost (= p Running) (= finished Unknown)))
(echo "DA04_control_action_confirmed_then_disconnect_unknown sat")
(check-sat)
(pop)

; daemon_runtime::update_daemon_runtime, processes::session_for, and the
; late-disconnect test in http_full_implementation/daemon.rs. The pointer
; lock serializes one admission and one sleep attempt on an online machine.
; The old socket can close after this pair or after a fresh registration.
; Provider support and allocation metadata are observations, not evidence
; that a provider will actually wake the sandbox.
(declare-const jobs Int)
(declare-const sleep-first Bool)
(declare-const pooled Bool)
(declare-const wake-provider Bool)
(declare-const sandbox-url Bool)
(declare-const resource-id Bool)
(declare-const replacement Bool)
(define-fun slept () Bool
  (and pooled wake-provider sandbox-url resource-id
       (= (+ jobs (ite sleep-first 0 1)) 0)))
(define-fun admitted () Bool (or (not sleep-first) (not slept)))
(define-fun after-jobs () Int (+ jobs (ite admitted 1 0)))
(declare-datatype Link ((Awake) (Asleep) (Offline)))
(define-fun before-close () Link (ite replacement Awake (ite slept Asleep Awake)))
(define-fun session-ended () Bool (or slept replacement))
(define-fun after-close () Link
  (ite (or session-ended replacement) before-close Offline))
(push)
(assert (>= jobs 0))
(assert (or (and slept (or (> after-jobs 0) (not pooled) (not wake-provider)
                           (not sandbox-url) (not resource-id)))
            (and slept (not replacement) (distinct after-close Asleep))
            (and replacement (distinct after-close Awake))))
(echo "DA05_serialized_sleep_and_admission_never_sleep_with_active_work unsat")
(check-sat)
(pop)
(push)
(assert (and (= jobs 0) slept (not admitted) (= after-close Asleep)))
(echo "DA05_control_idle_machine_sleeps_first sat")
(check-sat)
(pop)

; supervisor::finished_report tracks the exact JSON escape length of each
; prefix. floor_char_boundary can discard a partial codepoint only. All
; lengths here are encoded UTF-8 bytes, with a fixed 18-byte ASCII suffix.
(declare-const envelope Int)
(declare-const prefix Int)
(declare-const rounded Int)
(declare-const full Int)
(define-fun limit () Int 1048576)
(define-fun wire-length () Int
  (+ envelope (ite (> (+ envelope full) limit) (+ rounded 18) full)))
(push)
(assert (and (<= 0 envelope) (<= envelope (- limit 18))
             (<= 0 rounded) (<= rounded prefix)
             (<= (+ prefix 18) (- limit envelope))
             (<= prefix full) (> wire-length limit)))
(echo "DA06_rounded_escaped_output_and_envelope_fit_the_wire_budget unsat")
(check-sat)
(pop)
(push)
(assert (and (= envelope 234) (= rounded prefix)
             (= (+ prefix 18) (- limit envelope))
             (> full limit) (= wire-length limit)))
(echo "DA06_control_exact_boundary_with_truncation sat")
(check-sat)
(pop)

; supervisor::stop_child and supervise. A successful wait supplies a numeric
; code on Windows even for a forced stop. Unix reports a signal separately.
; std terminates a Windows process with code 1. A child exiting with 1 between
; try_wait and termination cannot be distinguished from a forced stop here.
; Any other code is its own exit. Model the observations, not causality.
(declare-datatype Request ((NoStop) (Terminate) (Deadline)))
(declare-datatype ChildEnd ((Returned (exit-code Int)) (Forced) (TimedOut) (WaitError)))
(declare-const request Request)
(declare-const windows Bool)
(declare-const already-done Bool)
(declare-const wait-ok Bool)
(declare-const code Int)
(define-fun observed () ChildEnd (ite has-code (Returned code) Forced))
(define-fun stopped () Bool
  (and (distinct request NoStop) (not already-done)
       (ite windows (= code 1) (not has-code))))
(define-fun outcome () ChildEnd
  (ite (not wait-ok) WaitError
    (ite stopped (ite (= request Deadline) TimedOut Forced) observed)))
(push)
(assert (and windows has-code wait-ok (not already-done) (= request Terminate)
             (= observed (Returned 1)) (= outcome Forced)))
(echo "DA07_code_only_mapping_misses_windows_termination sat")
(check-sat)
(pop)
(push)
(assert (and wait-ok (not already-done) (distinct request NoStop)
             (ite windows (and has-code (= code 1)) (not has-code))))
(assert (or (and (= request Terminate) (distinct outcome Forced))
            (and (= request Deadline) (distinct outcome TimedOut))))
(echo "DA07_forced_stop_and_timeout_preserve_their_distinct_reports unsat")
(check-sat)
(pop)
(push)
(assert (or (and (not wait-ok) (distinct outcome WaitError))
            (and wait-ok has-code
                 (or already-done (= request NoStop) (distinct code 1) (not windows))
                 (distinct outcome (Returned code)))))
(echo "DA07_preserve_observed_exits_and_never_report_success_on_wait_error unsat")
(check-sat)
(pop)
(push)
(assert (and windows wait-ok has-code already-done (= request Terminate)
             (= outcome (Returned 1))))
(echo "DA07_same_code_before_stop_remains_a_normal_exit sat")
(check-sat)
(pop)
(push)
(assert (and windows has-code (= request Deadline) (= outcome TimedOut)))
(echo "DA07_windows_deadline_reachable sat")
(check-sat)
(pop)
