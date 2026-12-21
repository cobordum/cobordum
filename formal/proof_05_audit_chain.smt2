; =============================================================================
; Proof 05: Tamper-Evident Audit Ledger & PQC Checkpoint Verification
; =============================================================================
; Verifies:
;   (5a) Tamper-Evidence: Under collision-resistant (injective) SHA3-256 hash
;        H(prev_hash, seq, payload) and EUF-CMA PQC checkpoint signatures:
;        - Base case: altering payload at any entry k strictly alters h_k.
;        - Inductive propagation: any hash divergence h_i != h'_i propagates
;          to h_{i+1} != h'_{i+1} regardless of attacker payload/seq edits.
;        - End-to-end 5-entry chain + PQC checkpoint: tampering with any
;          historical entry k in {1..4} strictly changes tip hash h_5 and
;          fails PQC checkpoint signature verification.
;   (5b) Monotonic Sequence Uniqueness: Strict append-only progression
;        seq(i+1) = seq(i) + 1 inductively establishes strict ordering
;        (i < j => seq(i) < seq(j)), guaranteeing zero duplicate and zero
;        out-of-order audit entries.
; =============================================================================

(set-logic ALL)

; -----------------------------------------------------------------------------
; 1. Cryptographic Primitives & Audit Ledger Sorts
; -----------------------------------------------------------------------------
(declare-sort Hash 0)
(declare-sort Payload 0)
(declare-sort PqcPubKey 0)
(declare-sort PqcSig 0)

(declare-const GENESIS_HASH Hash)

; Cryptographic hash function H(prev_hash, seq, payload) -> Hash
(declare-fun H (Hash Int Payload) Hash)

; Axiom A1: Collision Resistance (Injectivity of H)
(assert (forall ((p1 Hash) (s1 Int) (d1 Payload) (p2 Hash) (s2 Int) (d2 Payload))
  (=> (= (H p1 s1 d1) (H p2 s2 d2))
      (and (= p1 p2) (= s1 s2) (= d1 d2)))))

; Post-Quantum Checkpoint Signature Verification (e.g., ML-DSA-65 + Ed25519 hybrid)
(declare-fun signed_checkpoint (PqcPubKey Int Hash PqcSig) Bool)
(declare-fun verify_pqc_sig (PqcPubKey Int Hash PqcSig) Bool)

; Axiom A2: EUF-CMA Unforgeability of Signed Checkpoints
; A checkpoint signature issued over (pk, n, tip) verifies ONLY for (pk, n, tip).
(assert (forall ((pk PqcPubKey) (n Int) (tip Hash) (sig PqcSig) (n2 Int) (tip2 Hash))
  (=> (and (signed_checkpoint pk n tip sig)
           (verify_pqc_sig pk n2 tip2 sig))
      (and (= n2 n) (= tip2 tip)))))

; =============================================================================
; THEOREM 5a-1: Tamper-Evidence Base Case (Arbitrary Index k)
; Modifying the payload at entry k strictly changes its entry hash h_k.
; =============================================================================
(echo "THEOREM 5a_tamper_base: Modifying payload at entry k strictly changes entry hash h_k")
(push)
(declare-const prev Hash)
(declare-const prev_alt Hash)
(declare-const seq_k Int)
(declare-const seq_k_alt Int)
(declare-const payload_k Payload)
(declare-const payload_k_tampered Payload)
(assert (not (= payload_k payload_k_tampered)))
; Negated tamper-evidence: tampered entry collides with original hash
(assert (= (H prev seq_k payload_k)
           (H prev_alt seq_k_alt payload_k_tampered)))
(check-sat)
(pop)

; =============================================================================
; THEOREM 5a-2: Tamper-Evidence Inductive Propagation (Arbitrary Chain Length N)
; If hash at index i diverges (h_i != h'_i), then hash at index i+1 strictly
; diverges (h_{i+1} != h'_{i+1}) even if attacker also alters payload_{i+1} or seq_{i+1}.
; =============================================================================
(echo "THEOREM 5a_tamper_inductive_step: Any hash divergence h_i != h'_i propagates to h_{i+1} != h'_{i+1}")
(push)
(declare-const h_i Hash)
(declare-const h_i_tampered Hash)
(declare-const seq_next Int)
(declare-const seq_next_alt Int)
(declare-const payload_next Payload)
(declare-const payload_next_alt Payload)
(assert (not (= h_i h_i_tampered)))
; Negated propagation: downstream hash converges back to original
(assert (= (H h_i seq_next payload_next)
           (H h_i_tampered seq_next_alt payload_next_alt)))
(check-sat)
(pop)

; =============================================================================
; THEOREM 5a-3: End-to-End Chain & PQC Checkpoint Tamper-Evidence (Entries 1..5)
; Modifying ANY historical entry k in {1, 2, 3, 4} in a 5-entry ledger strictly
; changes tip hash h_5 and prevents verification against the PQC checkpoint.
; =============================================================================
(echo "THEOREM 5a_end_to_end_checkpoint_tamper: Modifying any historical entry k < 5 invalidates PQC checkpoint at tip h_5")
(push)
(declare-const pk PqcPubKey)
(declare-const sig PqcSig)

; Original payloads and hash chain (entries 1..5)
(declare-const d1 Payload) (declare-const d2 Payload) (declare-const d3 Payload)
(declare-const d4 Payload) (declare-const d5 Payload)
(declare-const h1 Hash) (declare-const h2 Hash) (declare-const h3 Hash)
(declare-const h4 Hash) (declare-const h5 Hash)

(assert (= h1 (H GENESIS_HASH 1 d1)))
(assert (= h2 (H h1 2 d2)))
(assert (= h3 (H h2 3 d3)))
(assert (= h4 (H h3 4 d4)))
(assert (= h5 (H h4 5 d5)))
(assert (signed_checkpoint pk 5 h5 sig))

; Tampered chain payloads and recomputed hashes (entries 1..5)
(declare-const d1_t Payload) (declare-const d2_t Payload) (declare-const d3_t Payload)
(declare-const d4_t Payload) (declare-const d5_t Payload)
(declare-const h1_t Hash) (declare-const h2_t Hash) (declare-const h3_t Hash)
(declare-const h4_t Hash) (declare-const h5_t Hash)

(assert (= h1_t (H GENESIS_HASH 1 d1_t)))
(assert (= h2_t (H h1_t 2 d2_t)))
(assert (= h3_t (H h2_t 3 d3_t)))
(assert (= h4_t (H h3_t 4 d4_t)))
(assert (= h5_t (H h4_t 5 d5_t)))

; Attacker tampers with at least one historical entry k in {1, 2, 3, 4}
(assert (or (not (= d1 d1_t))
            (not (= d2 d2_t))
            (not (= d3 d3_t))
            (not (= d4 d4_t))))

; Negated tamper-evidence: either tip hash matches OR tampered tip verifies against PQC checkpoint
(assert (or (= h5 h5_t)
            (verify_pqc_sig pk 5 h5_t sig)))
(check-sat)
(pop)

; =============================================================================
; THEOREM 5b-1: Inductive Proof of Strict Monotonicity from seq(i+1) = seq(i) + 1
; Base case (distance d = 1) and inductive step (d -> d + 1):
; For all i >= 1 and d >= 1, seq(i) < seq(i + d).
; =============================================================================
(echo "THEOREM 5b_sequence_monotonic_induction: Append-only rule seq(i+1) = seq(i) + 1 inductively implies seq(i) < seq(i+d)")
(push)
(declare-fun seq (Int) Int)
(assert (= (seq 1) 1))
(assert (forall ((k Int)) (=> (>= k 1) (= (seq (+ k 1)) (+ (seq k) 1)))))

(declare-const i Int)
(declare-const d Int)
(assert (>= i 1))
(assert (>= d 1))

; Negate conjunction of Base (d=1 => seq(i) < seq(i+1)) and Inductive Step (seq(i) < seq(i+d) => seq(i) < seq(i+d+1))
(assert (not (and
  (< (seq i) (seq (+ i 1)))
  (=> (< (seq i) (seq (+ i d)))
      (< (seq i) (seq (+ i d 1))))
)))
(check-sat)
(pop)

; =============================================================================
; THEOREM 5b-2: Monotonic Sequence Uniqueness & Zero Out-of-Order Entries
; From strict monotonicity (i < j => seq(i) < seq(j)), no two distinct entries
; can share a sequence number (no duplicates) and no earlier entry can have
; sequence >= a later entry (no out-of-order entries).
; =============================================================================
(echo "THEOREM 5b_sequence_uniqueness_and_order: Strict monotonicity guarantees zero duplicate and zero out-of-order audit entries")
(push)
(declare-fun seq (Int) Int)
; Strict monotonicity established inductively by Theorem 5b-1
(assert (forall ((a Int) (b Int))
  (=> (and (>= a 1) (< a b))
      (< (seq a) (seq b)))))

(declare-const i Int)
(declare-const j Int)
(assert (>= i 1))
(assert (>= j 1))

; Negated uniqueness + ordering: either distinct indices collide OR ordered indices invert
(assert (or
  (and (not (= i j)) (= (seq i) (seq j)))
  (and (< i j) (>= (seq i) (seq j)))
))
(check-sat)
(pop)
