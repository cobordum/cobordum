; Memory, secrets and skill lifecycle. Run with z3 -smt2 memory.smt2.
; "current" denotes e119e3e. "fixed" denotes this checkout.
; Digest labels are opaque equality tokens. -1 denotes a missing path,
; omitted expected_digest, or deletion as the target of an operation.
; Assume the owner row serializes commits and SQL rollback is atomic. The
; two-database tests in storage_transactions/memory.rs and
; http_full_implementation/memory.rs exercise those assumptions. These
; models do not reason about the hash, cryptographic primitives or SQL itself.
(set-logic QF_LIA)
(define-fun bit ((x Bool)) Int (ite x 1 0))

; MM01. domain/memory.rs check_memory_write_cas and check_memory_delete_cas.
; Non-forced replacements and deletes only. Append without a precondition
; computes a new target under lock. Idempotent writes are successful
; acknowledgements but never a second mutation. Different digests are
; necessary when demonstrating a lost write. There are no intervening
; commits between the two contenders (digest ABA is outside this property).
(define-fun allowed ((cur Int) (expected Int) (target Int)) Bool
  (ite (= target (- 1))
       (and (>= cur 0) (= expected cur))
       (ite (= cur (- 1)) (= expected (- 1))
            (or (= cur target) (= expected cur)))))
(define-fun changes ((cur Int) (expected Int) (target Int)) Bool
  (and (allowed cur expected target) (distinct cur target)))
(define-fun apply-change ((cur Int) (expected Int) (target Int)) Int
  (ite (changes cur expected target) target cur))
(push)
(declare-const base Int)(declare-const left Int)(declare-const right Int)
(assert (and (>= base (- 1)) (>= left (- 1)) (>= right (- 1))))
(define-fun after-left () Int (apply-change base base left))
(define-fun old-second () Bool (changes base base right))
(define-fun new-second () Bool (changes after-left base right))
(push)
(assert (and (>= base 0) (>= left 0) (= right (- 1))
             (changes base base left) old-second))
(echo "MM01_current_stale_delete_removes_new_write sat")
(check-sat)
(pop)
(push)
(assert (and (= base (- 1)) (distinct left right)
             (changes base base left) old-second))
(echo "MM01_current_two_creators_both_write sat")
(check-sat)
(pop)
(push)
(assert (and (changes base base left) new-second))
(echo "MM01_fixed_two_mutations_from_one_snapshot unsat")
(check-sat)
(pop)
(push)
(assert (and (changes base base left) (>= left 0)
             (allowed after-left base left) (not (changes after-left base left))))
(echo "MM01_control_identical_replay_is_a_noop sat")
(check-sat)
(pop)
(push)
(assert (and (>= base 0) (changes base base (- 1))
             (changes (- 1) (- 1) left)))
(echo "MM01_control_fresh_create_after_delete sat")
(check-sat)
(pop)
(pop)

; MM02. adapters/storage_sql/memory.rs refresh_store and delete_store.
; Decompose the path set into an unrelated count plus one tracked path.
; A mutation counts in its transaction, and stale metadata cannot be
; republished by patch. Whole-store removal leaves no rows for late writes.
(push)
(declare-const rest Int)(declare-const old Int)(declare-const target Int)
(declare-const expected Int)(declare-const stale-count Int)
(declare-const purge-first Bool)(declare-const remove-store Bool)
(declare-const force Bool)(declare-const rollback Bool)
(assert (and (>= rest 0) (>= old (- 1)) (>= target (- 1))
             (>= expected (- 1)) (>= stale-count 0)))
(define-fun initial () Int (+ rest (bit (>= old 0))))
(define-fun deleted-before () Bool (and remove-store purge-first))
(define-fun mutate () Bool
  (and (not deleted-before) (not rollback)
       (or (and force (>= target 0)) (changes old expected target))))
(define-fun updated-count () Int (+ rest (bit (>= target 0))))
(define-fun count-at-commit () Int
  (ite remove-store 0 (ite mutate updated-count initial)))
(define-fun rows-at-end () Int
  (ite (and remove-store (not purge-first)) 0
    (+ (ite deleted-before 0 rest)
       (bit (>= (ite mutate target (ite deleted-before (- 1) old)) 0)))))
(push)
(assert (and (= stale-count initial) (= old (- 1)) (>= target 0) mutate
             (not remove-store) (distinct stale-count rows-at-end)))
(echo "MM02_current_delayed_metadata_refresh_loses_a_create sat")
(check-sat)
(pop)
(push)
(assert (or (distinct count-at-commit rows-at-end)
            (and remove-store (> rows-at-end 0))
            (and rollback (not remove-store) (distinct initial rows-at-end))))
(echo "MM02_fixed_drift_or_orphan_or_rollback_leak unsat")
(check-sat)
(pop)
(push)
(assert (and force deleted-before (>= target 0) (= rows-at-end 0)))
(echo "MM02_control_late_forced_write_cannot_recreate_store sat")
(check-sat)
(pop)
(pop)

; MM03. app/secret_skill_memory_service/secrets.rs add_secret_version and
; skills.rs save_skill. Positive i32 revisions never wrap. A failed
; insert, snapshot mismatch or failed transaction leaves both the previous
; parent and its revision intact. An acknowledged retry must start from
; the newly observed revision.
(push)
(declare-const n Int)(declare-const seen Int)(declare-const retry Int)
(declare-const fresh-id Bool)(declare-const db-ok Bool)
(assert (and (<= 1 n) (<= n 2147483647)))
(define-fun publish ((db Int) (read Int) (free Bool) (ok Bool)) Bool
  (and (= db read) (<= 1 db) (< db 2147483647) free ok))
(define-fun first () Bool (publish n seen fresh-id db-ok))
(define-fun next () Int (ite first (+ seen 1) n))
(define-fun children-after () Int (ite first (+ n 1) n))
; The two baseline upserts could fail independently. db-ok denotes
; success of the child write. Old upserts silently replaced collisions.
(declare-const parent-ok Bool)
(define-fun old-parent () Int (ite parent-ok (+ seen 1) n))
(define-fun old-child () Int (ite (and parent-ok db-ok) (+ seen 1) n))
(push)
(assert (and (= n seen) (< n 2147483647) fresh-id
             (distinct old-parent old-child)))
(echo "MM03_current_failed_version_insert_advances_parent sat")
(check-sat)
(pop)
(push)
(assert (or (distinct next children-after) (> next 2147483647)
            (and (not first) (distinct next n))
            (and first (publish next seen true true))))
(echo "MM03_fixed_partial_commit_overflow_or_reused_version unsat")
(check-sat)
(pop)
(push)
(assert (and first (publish next retry true true) (= (+ retry 1) (+ n 2))))
(echo "MM03_control_two_successful_serialized_rotations sat")
(check-sat)
(pop)
(pop)

; MM04. app/secret_skill_memory_service/grants.rs create_grant and
; skills.rs provision_factory_assets. Per-identity count initially 0 or 1.
; One ownership lock orders both absence checks for the same key.
(push)
(declare-const initial Int)(declare-const time-a Int)(declare-const time-b Int)
(declare-const permitted-a Bool)(declare-const permitted-b Bool)
(assert (and (<= 0 initial) (<= initial 1) (distinct time-a time-b)))
(define-fun old-a () Bool (and permitted-a (= initial 0)))
(define-fun old-b () Bool (and permitted-b (= initial 0)))
(define-fun new-a () Bool (and old-a (not (and old-b (< time-b time-a)))))
(define-fun new-b () Bool (and old-b (not (and old-a (< time-a time-b)))))
(define-fun count-next () Int (+ initial (bit new-a) (bit new-b)))
(push)
(assert (> (+ initial (bit old-a) (bit old-b)) 1))
(echo "MM04_current_duplicate_grant_or_factory_skill sat")
(check-sat)
(pop)
(push)
(assert (distinct count-next (bit (or (= initial 1) permitted-a permitted-b))))
(echo "MM04_fixed_duplicate_or_missing_grant_or_factory_skill unsat")
(check-sat)
(pop)
(push)
(assert (and (= initial 0) permitted-a permitted-b new-b (= count-next 1)))
(echo "MM04_control_b_linearizes_first sat")
(check-sat)
(pop)
(pop)

; MM05. lifecycle.rs remove_owned_resource and consumers.rs save_credential_consumer.
; One live secret starts with zero references. The only two contenders
; are its deletion and a new credential attachment. Under the org lock
; the later operation sees a missing secret or a blocking reference.
(push)
(declare-const delete-at Int)(declare-const attach-at Int)
(declare-const valid-consumer Bool)(declare-const valid-deletion Bool)
(assert (distinct delete-at attach-at))
(define-fun attached () Bool
  (and valid-consumer (not (and valid-deletion (< delete-at attach-at)))))
(define-fun deleted () Bool
  (and valid-deletion (not (and valid-consumer (< attach-at delete-at)))))
; A baseline consumer validates at a separate read before writing.
; The baseline deletion tombstones the parent regardless of references.
(declare-const attach-read-at Int)
(assert (< attach-read-at attach-at))
(define-fun old-deleted () Bool valid-deletion)
(define-fun old-attached () Bool
  (and valid-consumer (or (not old-deleted) (< attach-read-at delete-at))))
(push)
(assert (and old-deleted old-attached (< delete-at attach-at)))
(echo "MM05_current_prechecked_write_can_orphan_a_credential sat")
(check-sat)
(pop)
(push)
(assert (or (and attached deleted)
            (and valid-consumer valid-deletion (not attached) (not deleted))))
(echo "MM05_fixed_orphan_or_double_rejection unsat")
(check-sat)
(pop)
(push)
(assert (and valid-consumer valid-deletion attached (not deleted)))
(echo "MM05_control_reference_blocks_deletion sat")
(check-sat)
(pop)
(pop)

; MM06. secrets.rs verify_project_secret_access + decrypt_snapshot.
; A grant is valid between issue and revoke. A monotone revision counter
; advances once at rotate. Reading the same revision immediately before
; and after grant validation proves that revision was accessible at that
; point, even when a grant was issued or revoked during the request.
(push)
(declare-const issue Int)(declare-const revoke Int)(declare-const rotate Int)
(declare-const read-metadata Int)(declare-const read-grant Int)(declare-const verify-metadata Int)
(assert (distinct issue revoke rotate read-metadata read-grant verify-metadata))
(assert (and (< read-metadata read-grant) (< read-grant verify-metadata)
             (< issue read-grant) (< read-grant revoke)))
(define-fun revision ((at Int)) Int (ite (< rotate at) 2 1))
(define-fun old-read () Int (revision verify-metadata))
(define-fun new-read () Int (revision read-metadata))
(define-fun permitted-read () Bool (= old-read new-read))
(push)
(assert (and (< revoke rotate) (= old-read 2)))
(echo "MM06_current_rotation_after_revocation_visible sat")
(check-sat)
(pop)
(push)
(assert (and permitted-read (distinct new-read (revision read-grant))))
(echo "MM06_fixed_revision_not_live_at_grant_check unsat")
(check-sat)
(pop)
(push)
(assert (and permitted-read (< revoke rotate) (= new-read 1)))
(echo "MM06_control_valid_read_can_finish_after_revocation sat")
(check-sat)
(pop)
(pop)

; MM07. skills.rs update_revision and skills/archive.rs edit.
; Track an arbitrary supporting path across one successful archive upload
; and one Markdown edit attempt. File labels include bytes and metadata,
; or -1 for absence. A pre-lock read can race with the upload. The locked
; read and the edit commit are in one transaction on the same live skill.
; The solver checks ordering, assuming exact revision reads and a splice
; that preserves the chosen supporting member. Rust tests check these
; assumptions against binary tar members and the actual storage adapter.
(push)
(declare-const original-file Int)(declare-const uploaded-file Int)
(declare-const speculative-read Int)(declare-const locked-read Int)
(declare-const upload-commit Int)(declare-const edit-finish Int)
(declare-const exact-blob Bool)(declare-const edit-ok Bool)
(assert (and (>= original-file (- 1)) (>= uploaded-file (- 1))
             (distinct speculative-read locked-read upload-commit edit-finish)
             (< speculative-read locked-read) (< locked-read edit-finish)
             (or (< upload-commit locked-read) (< edit-finish upload-commit))))
(define-fun file-at ((moment Int)) Int
  (ite (< upload-commit moment) uploaded-file original-file))
(define-fun published () Bool (and exact-blob edit-ok))
(define-fun final-file ((read-at Int)) Int
  (ite (and published (< upload-commit edit-finish))
       (file-at read-at) uploaded-file))
(push)
(assert (and published (>= uploaded-file 0)
             (distinct (final-file speculative-read) uploaded-file)))
(echo "MM07_control_speculative_markdown_edit_can_lose_uploaded_file sat")
(check-sat)
(pop)
(push)
(assert (or (and published (distinct (file-at locked-read) (file-at edit-finish)))
            (distinct (final-file locked-read) uploaded-file)))
(echo "MM07_fixed_wrong_predecessor_or_reverted_supporting_file unsat")
(check-sat)
(pop)
(push)
(assert (and published (< edit-finish upload-commit)
             (>= original-file 0) (= uploaded-file (- 1))
             (= (file-at locked-read) original-file)
             (= (final-file locked-read) (- 1))))
(echo "MM07_control_later_archive_can_remove_a_supporting_file sat")
(check-sat)
(pop)
(pop)
