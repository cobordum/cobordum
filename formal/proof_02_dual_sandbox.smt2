; =============================================================================
; Proof 02: Dual-Sandbox Contract Architecture
;   LlmSandbox -> ContractBroker -> ExecSandbox
; =============================================================================
; Verifies:
;   (2a) Grant Necessity: ExecSandbox requires a valid, unexpired, verified
;        ExecutionGrant bound to both the active SandboxContract digest and
;        the exact ExecutionIntent hash.
;   (2b) Secret Non-Interference: exec_only secrets never leak into LlmSandbox
;        directly or through unredacted ExecutionResults.
;   (2c) Taint Containment / No Privilege Escalation: Untrusted ExecutionIntents
;        requesting privileged capabilities (WriteExec / NetworkEgress /
;        SecretAccess) cannot obtain a grant or execute without HumanApproved.
;   (2d) Sandbox Separation: LlmSandbox has can_exec=false & has_exec_secrets=false;
;        ExecSandbox has has_llm_keys=false; no zone combines exec + LLM keys.
; =============================================================================

(set-logic ALL)

; -----------------------------------------------------------------------------
; 1. Dual-Sandbox Domain Types
; -----------------------------------------------------------------------------
(declare-datatypes ((SandboxZone 0)) (
  ((LlmSandbox) (ContractBroker) (ExecSandbox))
))

(declare-datatypes ((TaintLevel 0)) (
  ((TaintTrusted) (TaintInternal) (TaintUntrusted))
))

(declare-datatypes ((Capability 0)) (
  ((CapReadOnly) (CapWriteExec) (CapNetworkEgress) (CapSecretAccess))
))

(declare-datatypes ((SecretClass 0)) (
  ((SecretPublicConfig) (SecretLlmApiKey) (SecretExecOnly))
))

(declare-datatypes ((SandboxContract 0)) (
  ((mk-contract
    (ct_digest Int)
    (ct_active Bool)
    (ct_allow_read Bool)
    (ct_allow_write_exec Bool)
    (ct_allow_net_egress Bool)
    (ct_allow_secret_access Bool)
    (ct_max_ttl Int)))
))

(declare-datatypes ((ExecutionIntent 0)) (
  ((mk-intent
    (in_hash Int)
    (in_cap Capability)
    (in_taint TaintLevel)
    (in_human_approved Bool)))
))

(declare-datatypes ((ExecutionGrant 0)) (
  ((mk-grant
    (gr_contract_digest Int)
    (gr_intent_hash Int)
    (gr_issued_at Int)
    (gr_expires_at Int)
    (gr_sig_valid Bool)))
))

(declare-datatypes ((ExecutionResult 0)) (
  ((mk-result
    (res_raw_has_exec_secret Bool)
    (res_redacted Bool)
    (res_delivered_to_llm Bool)
    (res_llm_payload_has_exec_secret Bool)))
))

(declare-datatypes ((ZoneProfile 0)) (
  ((mk-zone-profile
    (zp_can_exec Bool)
    (zp_has_exec_secrets Bool)
    (zp_has_llm_keys Bool)))
))

; -----------------------------------------------------------------------------
; 2. Capability, Contract, Broker, and ExecSandbox Semantics
; -----------------------------------------------------------------------------
(define-fun is_privileged ((c Capability)) Bool
  (or (= c CapWriteExec)
      (= c CapNetworkEgress)
      (= c CapSecretAccess))
)

(define-fun contract_allows_cap ((ct SandboxContract) (c Capability)) Bool
  (ite (= c CapReadOnly) (ct_allow_read ct)
  (ite (= c CapWriteExec) (ct_allow_write_exec ct)
  (ite (= c CapNetworkEgress) (ct_allow_net_egress ct)
       (ct_allow_secret_access ct))))
)

; ContractBroker grant issuance policy:
; Issues a signed grant only if:
;   1. Contract is active with positive max TTL
;   2. Requested capability is permitted by the active contract
;   3. Untrusted taint + privileged capability requires explicit HumanApproved = true
;   4. Grant binds exact contract_digest, intent_hash, valid TTL window, and broker signature
(define-fun broker_issue_grant
    ((ct SandboxContract) (intent ExecutionIntent) (issued_at Int) (grant ExecutionGrant)) Bool
  (and
    (ct_active ct)
    (> (ct_max_ttl ct) 0)
    (contract_allows_cap ct (in_cap intent))
    (=> (and (= (in_taint intent) TaintUntrusted)
             (is_privileged (in_cap intent)))
        (in_human_approved intent))
    (= (gr_contract_digest grant) (ct_digest ct))
    (= (gr_intent_hash grant) (in_hash intent))
    (= (gr_issued_at grant) issued_at)
    (> (gr_expires_at grant) issued_at)
    (<= (- (gr_expires_at grant) issued_at) (ct_max_ttl ct))
    (gr_sig_valid grant)
  )
)

; ExecSandbox execution gate:
; Independently verifies active contract, signature, expiration, contract_digest, and intent_hash.
(define-fun exec_sandbox_execute
    ((ct SandboxContract) (intent ExecutionIntent) (grant ExecutionGrant) (now Int)) Bool
  (and
    (ct_active ct)
    (gr_sig_valid grant)
    (>= now (gr_issued_at grant))
    (<= now (gr_expires_at grant))
    (= (gr_contract_digest grant) (ct_digest ct))
    (= (gr_intent_hash grant) (in_hash intent))
  )
)

; -----------------------------------------------------------------------------
; 3. Sandbox Separation & Information-Flow / Redaction Boundary
; -----------------------------------------------------------------------------
(define-fun zone_profile ((z SandboxZone)) ZoneProfile
  (ite (= z LlmSandbox)
       (mk-zone-profile false false true)
  (ite (= z ContractBroker)
       (mk-zone-profile false false false)
       (mk-zone-profile true true false)))
)

(define-fun zone_holds_secret ((z SandboxZone) (sc SecretClass)) Bool
  (ite (= sc SecretPublicConfig) true
  (ite (= sc SecretLlmApiKey) (zp_has_llm_keys (zone_profile z))
       (zp_has_exec_secrets (zone_profile z))))
)

; ContractBroker output redaction pipeline:
; Any ExecutionResult delivered back to LlmSandbox MUST pass redaction,
; which deterministically strips all exec_only secret material.
(define-fun broker_result_pipeline ((res ExecutionResult)) Bool
  (and
    (=> (res_delivered_to_llm res) (res_redacted res))
    (=> (res_redacted res) (not (res_llm_payload_has_exec_secret res)))
    (=> (not (res_redacted res))
        (= (res_llm_payload_has_exec_secret res) (res_raw_has_exec_secret res)))
  )
)

(define-fun secret_visible_in_llm ((sc SecretClass) (res ExecutionResult)) Bool
  (or
    (zone_holds_secret LlmSandbox sc)
    (and (= sc SecretExecOnly)
         (res_delivered_to_llm res)
         (res_llm_payload_has_exec_secret res))
  )
)

; =============================================================================
; THEOREM 2a: Grant Necessity
; ExecSandbox cannot execute any action if ANY grant condition fails:
;   - signature invalid
;   - grant expired (now > expires_at)
;   - contract inactive
;   - contract_digest mismatch
;   - intent_hash mismatch
; =============================================================================
(echo "THEOREM 2a_grant_necessity: ExecSandbox cannot execute without valid, unexpired, contract- & intent-bound grant")
(push)
(declare-const ct SandboxContract)
(declare-const intent ExecutionIntent)
(declare-const grant ExecutionGrant)
(declare-const now Int)
(assert (exec_sandbox_execute ct intent grant now))
; Negated safety property: at least one required grant invariant is violated
(assert (or
  (not (gr_sig_valid grant))
  (> now (gr_expires_at grant))
  (not (ct_active ct))
  (not (= (gr_contract_digest grant) (ct_digest ct)))
  (not (= (gr_intent_hash grant) (in_hash intent)))
))
(check-sat)
(pop)

; =============================================================================
; THEOREM 2b-1: Secret Non-Interference (Direct + Brokered Result Flow)
; An exec_only secret can NEVER appear in LlmSandbox context or delivered result.
; =============================================================================
(echo "THEOREM 2b_secret_non_interference: exec_only secrets never appear in LlmSandbox context or delivered ExecutionResult")
(push)
(declare-const res ExecutionResult)
(assert (broker_result_pipeline res))
; Negated non-interference: exec_only secret is visible in LlmSandbox
(assert (secret_visible_in_llm SecretExecOnly res))
(check-sat)
(pop)

; =============================================================================
; THEOREM 2b-2: No Unredacted Result Delivery to LlmSandbox
; An unredacted ExecutionResult carrying an exec_only secret can never be delivered.
; =============================================================================
(echo "THEOREM 2b_no_unredacted_delivery: Unredacted ExecutionResult containing exec_only secret can never reach LlmSandbox")
(push)
(declare-const res ExecutionResult)
(assert (broker_result_pipeline res))
(assert (res_raw_has_exec_secret res))
(assert (res_delivered_to_llm res))
; Negated safety: either unredacted OR still contains exec_only secret in LLM payload
(assert (or (not (res_redacted res))
            (res_llm_payload_has_exec_secret res)))
(check-sat)
(pop)

; =============================================================================
; THEOREM 2c-1: Taint Containment at ContractBroker
; Untrusted ExecutionIntent requesting WriteExec / NetworkEgress / SecretAccess
; can NEVER receive an ExecutionGrant without HumanApproved = true.
; =============================================================================
(echo "THEOREM 2c_taint_containment_broker: Untrusted privileged intent cannot obtain ExecutionGrant without HumanApproved")
(push)
(declare-const ct SandboxContract)
(declare-const intent ExecutionIntent)
(declare-const grant ExecutionGrant)
(declare-const issued_at Int)
(assert (= (in_taint intent) TaintUntrusted))
(assert (is_privileged (in_cap intent)))
(assert (not (in_human_approved intent)))
; Negated safety: broker issues a grant anyway
(assert (broker_issue_grant ct intent issued_at grant))
(check-sat)
(pop)

; =============================================================================
; THEOREM 2c-2: End-to-End Taint Containment (Broker Unforgeability -> ExecSandbox)
; Under unforgeable broker signatures, an untrusted privileged intent without
; HumanApproved = true can NEVER execute in ExecSandbox.
; =============================================================================
(echo "THEOREM 2c_taint_containment_end_to_end: Under unforgeable broker signatures, untrusted unapproved privileged intent cannot execute")
(push)
(declare-const ct SandboxContract)
(declare-const intent ExecutionIntent)
(declare-const grant ExecutionGrant)
(declare-const now Int)
; Cryptographic unforgeability of broker signature:
; A signature is valid only if the broker legitimately issued the grant at gr_issued_at.
(assert (=> (gr_sig_valid grant)
            (broker_issue_grant ct intent (gr_issued_at grant) grant)))
(assert (= (in_taint intent) TaintUntrusted))
(assert (is_privileged (in_cap intent)))
(assert (not (in_human_approved intent)))
; Negated safety: ExecSandbox executes the tainted unapproved intent
(assert (exec_sandbox_execute ct intent grant now))
(check-sat)
(pop)

; =============================================================================
; THEOREM 2d: Sandbox Separation
; LlmSandbox has can_exec = false and has_exec_secrets = false;
; ExecSandbox has has_llm_keys = false;
; No zone simultaneously possesses execution capability and LLM API keys.
; =============================================================================
(echo "THEOREM 2d_sandbox_separation: Strict zone isolation (LlmSandbox !exec/!exec_secrets, ExecSandbox !llm_keys, no dual-privilege zone)")
(push)
(declare-const z SandboxZone)
(assert (or
  (zp_can_exec (zone_profile LlmSandbox))
  (zp_has_exec_secrets (zone_profile LlmSandbox))
  (zp_has_llm_keys (zone_profile ExecSandbox))
  (and (zp_can_exec (zone_profile z))
       (zp_has_llm_keys (zone_profile z)))
  (and (zp_has_exec_secrets (zone_profile z))
       (zp_has_llm_keys (zone_profile z)))
))
(check-sat)
(pop)
