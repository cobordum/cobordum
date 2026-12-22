; Source R = crates/cobordum-app/src/agent_runtime_service.rs at e119e3e.
; I = replacement agent_runtime_service/interactions.rs. SQL sequencing in
; crates/cobordum-adapters/src/storage_sql/transactions.rs, WriteTx::append_event.
; One tenant, one SQL store for events and resources, atomic transaction
; visibility, no pre-existing inconsistent data. No external delivery,
; external tool effect, full-model execution or eventual progress claims.
(set-logic QF_LIA)

; RT26. A batch of k calls is stored before its originating ModelOutput.
; R:2341-2361,2372-2395 upserts each row then appends the event. An observed
; prefix may result from an interruption or failure. I::persist_model_output
; stages the rows and event in a single resource transaction and publishes
; only after commit. A rejected or interrupted transaction leaves no prefix.
(push)
(declare-const calls Int)
(declare-const prepared Int)
(declare-const log-ready Bool)
(declare-const commit-ok Bool)
(assert (and (>= calls 1) (<= calls 64) (>= prepared 0) (<= prepared calls)))
(define-fun append-ok () Bool (and (= prepared calls) log-ready))
(define-fun published ((tx Bool)) Bool (and append-ok (or (not tx) commit-ok)))
(define-fun visible ((tx Bool)) Int
  (ite tx (ite (and append-ok commit-ok) prepared 0) prepared))
(define-fun partial ((tx Bool)) Bool
  (or (and (published tx) (distinct (visible tx) calls))
      (and (not (published tx)) (> (visible tx) 0))))
(push)
(assert (and (< prepared calls) (partial false)))
(echo "RT26_current_partial_tool_batch sat")
(check-sat)
(pop)
(push)
(assert (and (= prepared calls) (not log-ready) (partial false)))
(echo "RT26_current_missing_model_output sat")
(check-sat)
(pop)
(push)
(assert (partial true))
(echo "RT26_fixed_partial_tool_batch unsat")
(check-sat)
(pop)
(assert (and (= calls 64) (published true) (= (visible true) 64)))
(echo "RT26_control_full_batch_committed sat")
(check-sat)
(pop)

; RT27. Ready custom call, two possible completion attempts and one
; original result slot. R:1458-1562 persists Completed before ToolResult.
; I::finish_tool locks and compares the stored state, replaces it, appends
; ToolResult, commits, then publishes. The second caller sees the committed
; state. This models durable writes only, not replay of external effects.
(push)
(declare-const first-log-ok Bool)
(declare-const first-commit-ok Bool)
(declare-const retry Bool)
(declare-const second-log-ok Bool)
(declare-const second-commit-ok Bool)
(define-fun first-terminal ((tx Bool)) Bool
  (or (not tx) (and first-log-ok first-commit-ok)))
(define-fun first-result ((tx Bool)) Bool
  (and first-log-ok (or (not tx) first-commit-ok)))
(define-fun second-claim ((tx Bool)) Bool
  (and retry (not (first-terminal tx))))
(define-fun second-terminal ((tx Bool)) Bool
  (and (second-claim tx) (or (not tx) (and second-log-ok second-commit-ok))))
(define-fun second-result ((tx Bool)) Bool
  (and (second-claim tx) second-log-ok (or (not tx) second-commit-ok)))
(define-fun terminal ((tx Bool)) Bool
  (or (first-terminal tx) (second-terminal tx)))
(define-fun results ((tx Bool)) Int
  (+ (ite (first-result tx) 1 0) (ite (second-result tx) 1 0)))
(define-fun mismatched ((tx Bool)) Bool
  (distinct (results tx) (ite (terminal tx) 1 0)))
(push)
(assert (and (not first-log-ok) retry second-log-ok second-commit-ok (mismatched false)))
(echo "RT27_current_failed_append_strands_completion sat")
(check-sat)
(pop)
(push)
(assert (mismatched true))
(echo "RT27_fixed_terminal_result_mismatch unsat")
(check-sat)
(pop)
(push)
(assert (and (not first-log-ok) (second-claim true) (= (results true) 1)))
(echo "RT27_control_append_failure_retry sat")
(check-sat)
(pop)
(assert (and retry (first-result true) (not (second-claim true))))
(echo "RT27_control_duplicate_suppressed sat")
(check-sat)
(pop)

; RT28. Resolve one open question or human denial and write its result.
; R:1324-1339,1373-1384,1419-1448. I::prepare_resolved_tool supplies a
; terminal claim and matching ToolResult to resolve_and_claim_tool.
; A failed claim, exhausted agent sequence or failed commit rolls back
; both resources. A nonterminal approval is a different branch.
(push)
(declare-const current-open Bool)
(declare-const matching-tool Bool)
(declare-const tip Int)
(declare-const commit-ok Bool)
(assert (and (>= tip 0) (<= tip 9223372036854775807)))
(define-fun can-append () Bool (< tip 9223372036854775807))
(define-fun both () Bool (and current-open matching-tool))
(define-fun durable () Bool (and both can-append commit-ok))
(define-fun closed ((tx Bool)) Bool (ite tx durable current-open))
(define-fun completed ((tx Bool)) Bool (ite tx durable both))
(define-fun has-result ((tx Bool)) Bool (ite tx durable (and both can-append)))
(define-fun broken ((tx Bool)) Bool
  (or (distinct (closed tx) (completed tx)) (distinct (closed tx) (has-result tx))))
(push)
(assert (and both (not can-append) (broken false)))
(echo "RT28_current_closed_form_without_result sat")
(check-sat)
(pop)
(push)
(assert (broken true))
(echo "RT28_fixed_form_terminal_result_split unsat")
(check-sat)
(pop)
(push)
(assert (and both (not can-append) (not (closed true)) (not (completed true))))
(echo "RT28_control_exhausted_log_leaves_claim_open sat")
(check-sat)
(pop)
(assert (and (= tip 9223372036854775806) (closed true) (has-result true)))
(echo "RT28_control_last_result_slot sat")
(check-sat)
(pop)
