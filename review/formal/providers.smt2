; Provider response admission in model_providers/{protocol,stream}.rs.
; The inputs here are parsed events. JSON syntax, byte limits, protocol field
; extraction and real HTTP delivery are tested separately over loopback.
; "valid" summarizes the batch checks for names, argument objects, identity
; agreement and uniqueness. "frame" denotes JSON success or an observed stream
; terminator, never a transport EOF. Errors are absorbing before admission.
(set-logic ALL)
(declare-datatype Wire ((Chat) (Messages) (Native) (Responses)))
(declare-datatype Finish ((Natural) (ExplicitTools) (Length) (Filtered) (Refused) (Invalid)))
(declare-datatype Decision ((Reject) (EndTurn) (ToolUse) (MaxTokens) (ContentFilter) (Refusal)))
(define-fun decoded ((w Wire) (f Finish) (calls Bool)) Decision
  (ite (= f Length) MaxTokens
   (ite (and (= f Filtered) (not (= w Messages))) ContentFilter
    (ite (and (= f Refused) (or (= w Messages) (= w Chat))) Refusal
     (ite (= f Natural)
       (ite (and calls (or (= w Native) (= w Responses))) ToolUse EndTurn)
       (ite (and (= f ExplicitTools) (or (= w Messages) (= w Chat))) ToolUse Reject))))))
(define-fun admit ((w Wire) (f Finish) (frame Bool) (error Bool) (refusal-part Bool)
                   (calls Bool) (valid Bool)) Decision
  (let ((d (decoded w f calls)))
    (ite (or (not frame) error (= d Reject)) Reject
      (ite (or (= d MaxTokens) (= d ContentFilter) (= d Refusal)) d
        (ite refusal-part Refusal
          (ite (= d ToolUse)
            (ite (and calls valid) ToolUse Reject)
            (ite calls Reject EndTurn)))))))
(declare-const w Wire)
(declare-const f Finish)
(declare-const closed Bool)
(declare-const failed Bool)
(declare-const refused Bool)
(declare-const calls Bool)
(declare-const valid Bool)
(define-fun result () Decision (admit w f closed failed refused calls valid))

; Old Chat precedence was has_calls || finish_reason == "tool_calls"
; before interpreting length and content_filter. Show the difference.
(push)
(assert (and (= w Chat) (= f Filtered) closed (not failed) calls valid))
(assert (and (or calls (= f ExplicitTools)) (= result ContentFilter)))
(echo "PR01_legacy_filtered_call_would_have_been_executable sat")
(check-sat)
(pop)
(push)
(assert (or (not closed) failed))
(assert (distinct result Reject))
(echo "PR01_no_success_from_unterminated_or_failed_stream unsat")
(check-sat)
(pop)
(push)
(assert (and closed (not failed) calls))
(assert (or (and (= f Length) (distinct result MaxTokens))
            (and (= f Filtered) (not (= w Messages)) (distinct result ContentFilter))
            (and (= f Refused) (or (= w Chat) (= w Messages)) (distinct result Refusal))))
(echo "PR01_protected_stops_survive_even_invalid_partial_arguments unsat")
(check-sat)
(pop)
(push)
; Compare the staged decoder with the independent allow-list by protocol.
(assert (distinct (= result ToolUse)
  (and closed (not failed) (not refused) calls valid
    (or (and (= w Chat) (= f ExplicitTools))
        (and (= w Messages) (= f ExplicitTools))
        (and (= w Native) (= f Natural))
        (and (= w Responses) (= f Natural))))))
(echo "PR01_all_and_only_complete_authorized_batches_are_exposed unsat")
(check-sat)
(pop)
(push)
(assert (and (= (admit Chat ExplicitTools true false false true true) ToolUse)
             (= (admit Messages ExplicitTools true false false true true) ToolUse)
             (= (admit Native Natural true false false true true) ToolUse)
             (= (admit Responses Natural true false false true true) ToolUse)
             (= (admit Responses Natural true false true true true) Refusal)
             (= (admit Chat Natural true false false false true) EndTurn)))
(echo "PR01_control_all_four_tool_paths_refusal_and_plain_text sat")
(check-sat)
(pop)

; Draft::finish inserts each nonempty provider ID in a fresh BTreeSet
; before returning the batch. Equality on integer symbols models string
; equality. Induct on the successful prefix, with any earlier ID tracked.
(define-sort IdSet () (Array Int Bool))
(define-fun empty () IdSet ((as const IdSet) false))
(define-fun accepted ((seen IdSet) (id Int)) Bool (not (select seen id)))
(declare-const seen IdSet)
(declare-const first Int)
(declare-const current Int)
(push)
(assert (or (not (accepted empty first))
            (accepted (store empty first true) first)))
(echo "PR02_first_id_is_fresh_and_cannot_repeat_immediately unsat")
(check-sat)
(pop)
(push)
(assert (and (select seen first) (accepted seen current)))
(assert (or (= first current) (accepted (store seen current true) first)))
(echo "PR02_induction_no_later_successful_insert_can_reuse_or_forget_an_id unsat")
(check-sat)
(pop)
(push)
(assert (and (distinct first current) (accepted (store empty first true) current)))
(echo "PR02_control_parallel_distinct_call_ids sat")
(check-sat)
(pop)
