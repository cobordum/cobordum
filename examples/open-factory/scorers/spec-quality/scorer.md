---
name: Spec Completeness Scorer
description: Grades whether the specification stage produced clear contracts and verifiable acceptance criteria.
stages:
  - spec
output: classification
labels:
  - value: pass
    score: 1.0
    description: Specification includes clear contracts, edge cases, and verifiable acceptance criteria.
  - value: partial
    score: 0.5
    description: Specification addresses the happy path but misses edge cases or security constraints.
  - value: fail
    score: 0.0
    description: Specification is vague, incomplete, or unsafe.
passingScore: 0.75
samplingRate: 100
---
Evaluate the generated technical specification for clarity, concrete contracts, security invariants, and testable acceptance criteria. Classify as `pass`, `partial`, or `fail`.
