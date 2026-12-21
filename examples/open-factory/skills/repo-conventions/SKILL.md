---
name: repo-conventions
description: Factory-wide engineering conventions and safety checklist shared by all workers.
---
# Repository Conventions

- Never commit plaintext secrets or credentials.
- Enforce least-privilege permissions and fail-closed validation on all external inputs.
- Keep diffs minimal, deterministic, and backed by automated tests.
