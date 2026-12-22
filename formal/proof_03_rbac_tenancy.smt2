; =============================================================================
; Proof 03: Cobordum RBAC Action Implication DAG & Multi-Tenant Isolation
; =============================================================================
; Verifies:
;   (3a) Cross-Tenant Isolation: Membership solely in org_A can never authorize
;        any org or project action in org_B (org_A != org_B).
;   (3b) API Key Non-Owner: An OrgApiKey principal can never satisfy org.own
;        (e.g., DELETE /orgs/{id} or owner assignment).
;   (3c) Member Default-Deny on Projects: An org member without an explicit
;        project_membership has zero project actions (project.read, project.manage,
;        agent.read, agent.operate, etc. are all false).
;   (3d) Last-Owner Preservation: If owner_count(org) == 1, no valid state
;        transition can demote or remove that owner, and owner_count >= 1 is
;        an inductive invariant.
;   (3e) Action Implication DAG Non-Escalation: Lower privileges never imply
;        higher actions across the transitive closure.
; =============================================================================

(set-logic ALL)

; -----------------------------------------------------------------------------
; 1. RBAC Domain Types
; -----------------------------------------------------------------------------
(declare-sort Principal 0)
(declare-sort OrgId 0)
(declare-sort ProjectId 0)

(declare-datatypes ((PrincipalKind 0)) (
  ((PkUser) (PkOrgApiKey) (PkMachineDaemon))
))

(declare-datatypes ((OrgRole 0)) (
  ((OrgOwner) (OrgAdmin) (OrgMember))
))

(declare-datatypes ((ProjectRole 0)) (
  ((ProjAdmin) (ProjDeveloper) (ProjOperator) (ProjViewer))
))

(declare-datatypes ((Action 0)) (
  (
    (ActOrgOwn)
    (ActOrgManage)
    (ActOrgRead)
    (ActOrgSecretsManage)
    (ActOrgSecretsList)
    (ActProjectAccessManage)
    (ActProjectManage)
    (ActProjectRead)
    (ActProjectSecretsManage)
    (ActProjectSecretsList)
    (ActAgentOperate)
    (ActAgentRead)
    (ActMachineManage)
    (ActMachineRead)
  )
))

; -----------------------------------------------------------------------------
; 2. Cobordum Action Implication DAG (Constructed from Direct Edges)
; -----------------------------------------------------------------------------
(define-fun direct_implies ((a Action) (b Action)) Bool
  (or
    (and (= a ActOrgOwn) (= b ActOrgManage))
    (and (= a ActOrgManage) (= b ActOrgRead))
    (and (= a ActOrgManage) (= b ActOrgSecretsManage))
    (and (= a ActOrgManage) (= b ActMachineManage))
    (and (= a ActOrgSecretsManage) (= b ActOrgSecretsList))
    (and (= a ActMachineManage) (= b ActMachineRead))
    (and (= a ActProjectManage) (= b ActProjectRead))
    (and (= a ActProjectManage) (= b ActProjectSecretsManage))
    (and (= a ActProjectSecretsManage) (= b ActProjectSecretsList))
    (and (= a ActAgentOperate) (= b ActAgentRead))
  )
)

; Reflexive-transitive closure up to DAG depth 3 (max path length in DAG is 3:
; OrgOwn -> OrgManage -> OrgSecretsManage -> OrgSecretsList)
(define-fun implies_le1 ((a Action) (b Action)) Bool
  (or (= a b) (direct_implies a b))
)

(define-fun implies_le2 ((a Action) (b Action)) Bool
  (or (implies_le1 a b)
      (exists ((m Action)) (and (direct_implies a m) (implies_le1 m b))))
)

(define-fun action_implies ((a Action) (b Action)) Bool
  (or (implies_le2 a b)
      (exists ((m Action)) (and (direct_implies a m) (implies_le2 m b))))
)

; Role-to-action mappings
(define-fun org_role_grants ((r OrgRole) (target Action)) Bool
  (ite (= r OrgOwner) (action_implies ActOrgOwn target)
  (ite (= r OrgAdmin) (action_implies ActOrgManage target)
       (action_implies ActOrgRead target)))
)

(define-fun project_role_grants ((r ProjectRole) (target Action)) Bool
  (ite (= r ProjAdmin)
       (or (action_implies ActProjectAccessManage target)
           (action_implies ActProjectManage target)
           (action_implies ActAgentOperate target))
  (ite (= r ProjDeveloper)
       (or (action_implies ActProjectManage target)
           (action_implies ActAgentOperate target))
  (ite (= r ProjOperator)
       (or (action_implies ActProjectRead target)
           (action_implies ActAgentOperate target))
       (or (action_implies ActProjectRead target)
           (action_implies ActAgentRead target)))))
)

; -----------------------------------------------------------------------------
; 3. Principal Membership & Authorization Functions
; -----------------------------------------------------------------------------
(declare-fun principal_kind (Principal) PrincipalKind)
(declare-fun project_org (ProjectId) OrgId)

; Raw membership tables
(declare-fun has_org_membership (Principal OrgId) Bool)
(declare-fun raw_org_role (Principal OrgId) OrgRole)
(declare-fun has_proj_membership (Principal OrgId ProjectId) Bool)
(declare-fun raw_proj_role (Principal OrgId ProjectId) ProjectRole)

; Concrete membership policy, also called by the compiled Rust comparison.
; Neither machine daemons nor API keys with a corrupt owner row are members.
(define-fun effective_member ((k PrincipalKind) (member Bool) (role OrgRole)) Bool
  (and member (distinct k PkMachineDaemon)
       (not (and (= k PkOrgApiKey) (= role OrgOwner)))))

(define-fun grant_project ((role OrgRole) (assigned Bool) (pr ProjectRole) (a Action)) Bool
  (ite (or (= role OrgOwner) (= role OrgAdmin))
       (project_role_grants ProjAdmin a)
       (and assigned (project_role_grants pr a))))

(define-fun has_effective_org_role ((p Principal) (o OrgId)) Bool
  (effective_member (principal_kind p) (has_org_membership p o) (raw_org_role p o)))

(define-fun can_org ((p Principal) (o OrgId) (a Action)) Bool
  (and (has_effective_org_role p o)
       (org_role_grants (raw_org_role p o) a)))

; The resource lookup must establish the project's organization independently.
(define-fun can_project ((p Principal) (o OrgId) (proj ProjectId) (a Action)) Bool
  (and (= (project_org proj) o)
       (has_effective_org_role p o)
       (grant_project (raw_org_role p o) (has_proj_membership p o proj)
                      (raw_proj_role p o proj) a)))

; -----------------------------------------------------------------------------
; 4. Membership Mutation State Transition Model (Last-Owner Protection)
; -----------------------------------------------------------------------------
(declare-datatypes ((MembershipAction 0)) (
  ((MaKeep) (MaPromoteToOwner) (MaDemoteOwner) (MaRemoveOwner) (MaChangeNonOwner))
))

(define-fun valid_membership_transition
    ((actor_role OrgRole)
     (owners_before Int)
     (op MembershipAction)
     (owners_after Int)) Bool
  (and
    ; Actor must at least have org.manage
    (org_role_grants actor_role ActOrgManage)
    (or
      (and (= op MaKeep)
           (= owners_after owners_before))
      ; Promoting/inviting a new owner requires OrgOwner
      (and (= op MaPromoteToOwner)
           (= actor_role OrgOwner)
           (= owners_after (+ owners_before 1)))
      ; Demoting an owner requires OrgOwner AND strictly more than 1 owner
      (and (= op MaDemoteOwner)
           (= actor_role OrgOwner)
           (> owners_before 1)
           (= owners_after (- owners_before 1)))
      ; Removing an owner requires OrgOwner AND strictly more than 1 owner
      (and (= op MaRemoveOwner)
           (= actor_role OrgOwner)
           (> owners_before 1)
           (= owners_after (- owners_before 1)))
      ; Non-owner membership mutations leave owner_count unchanged
      (and (= op MaChangeNonOwner)
           (= owners_after owners_before))
    )
  )
)

; =============================================================================
; THEOREM 3a: Cross-Tenant Isolation
; A principal with org membership solely in org_A can NEVER be authorized for
; any org action OR any project action in org_B (org_A != org_B).
; =============================================================================
(echo "THEOREM 3a_cross_tenant_isolation: Membership only in org_A can never authorize any action in org_B != org_A")
(push)
(declare-const p Principal)
(declare-const org_A OrgId)
(declare-const org_B OrgId)
(declare-const proj ProjectId)
(declare-const act Action)
(assert (not (= org_A org_B)))
; Principal's org membership is strictly restricted to org_A
(assert (forall ((o OrgId)) (=> (has_org_membership p o) (= o org_A))))
; Negated isolation: authorized for either an org action or a project action in org_B
(assert (or (can_org p org_B act)
            (can_project p org_B proj act)))
(check-sat)
(pop)

; =============================================================================
; THEOREM 3b: API Key Non-Owner
; An OrgApiKey principal can NEVER satisfy org.own (e.g., DELETE /orgs/{id}
; or inviting/modifying an owner), regardless of raw DB role.
; =============================================================================
(echo "THEOREM 3b_api_key_non_owner: API keys cannot own and machine daemons have no API permissions")
(push)
(declare-const p Principal)
(declare-const o OrgId)
(declare-const proj ProjectId)
(declare-const act Action)
(assert (or (and (= (principal_kind p) PkOrgApiKey) (can_org p o ActOrgOwn))
            (and (= (principal_kind p) PkMachineDaemon)
                 (or (can_org p o act) (can_project p o proj act)))))
(check-sat)
(pop)

; =============================================================================
; THEOREM 3c: Member Default-Deny on Projects
; An org member without an explicit project_membership has ZERO project actions
; (project.read, project.manage, agent.read, agent.operate, etc. are all false).
; =============================================================================
(echo "THEOREM 3c_member_default_deny: Org member without explicit project_membership has zero project actions")
(push)
(declare-const p Principal)
(declare-const o OrgId)
(declare-const proj ProjectId)
(declare-const act Action)
(assert (has_org_membership p o))
(assert (= (raw_org_role p o) OrgMember))
(assert (not (has_proj_membership p o proj)))
; Negated default-deny: member is authorized for some project action
(assert (can_project p o proj act))
(check-sat)
(pop)

; =============================================================================
; THEOREM 3d-1: Last-Owner Preservation (Single Owner Cannot Be Demoted/Removed)
; If owner_count(org) == 1, no valid state transition can demote or remove that owner.
; =============================================================================
(echo "THEOREM 3d_last_owner_preservation: When owner_count == 1, no transition can demote or remove the last owner")
(push)
(declare-const actor_role OrgRole)
(declare-const op MembershipAction)
(declare-const owners_after Int)
(assert (valid_membership_transition actor_role 1 op owners_after))
; Negated preservation: last owner is demoted or removed
(assert (or (= op MaDemoteOwner) (= op MaRemoveOwner)))
(check-sat)
(pop)

; =============================================================================
; THEOREM 3d-2: Owner Count Inductive Invariant
; Starting from any valid org state with owner_count >= 1, every valid
; membership transition preserves owner_count >= 1.
; =============================================================================
(echo "THEOREM 3d_owner_count_inductive: Every valid membership transition preserves owner_count >= 1")
(push)
(declare-const actor_role OrgRole)
(declare-const owners_before Int)
(declare-const op MembershipAction)
(declare-const owners_after Int)
(assert (>= owners_before 1))
(assert (valid_membership_transition actor_role owners_before op owners_after))
; Negated invariant: owner_count drops below 1
(assert (< owners_after 1))
(check-sat)
(pop)

; =============================================================================
; THEOREM 3e: Action Implication DAG Non-Escalation
; Lower-tier actions never transitively imply higher-tier actions.
; =============================================================================
(echo "THEOREM 3e_dag_non_escalation: Lower actions never imply privileged actions in the implication DAG")
(push)
(assert (or
  (action_implies ActOrgManage ActOrgOwn)
  (action_implies ActOrgRead ActOrgManage)
  (action_implies ActOrgSecretsList ActOrgSecretsManage)
  (action_implies ActProjectRead ActProjectManage)
  (action_implies ActProjectSecretsList ActProjectSecretsManage)
  (action_implies ActAgentRead ActAgentOperate)
  (action_implies ActMachineRead ActMachineManage)
  (project_role_grants ProjDeveloper ActProjectAccessManage)
  (project_role_grants ProjOperator ActProjectManage)
  (project_role_grants ProjViewer ActAgentOperate)
))
(check-sat)
(pop)
