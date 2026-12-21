---
displayName: Pull Request Review Automation
enabled: true
stage: review
triggers:
  - provider: github
    event: pull_request_opened
    filter:
      base_branch: main
---
Inspect the newly opened pull request against main, audit security invariants and test coverage, and post a structured review verdict.
