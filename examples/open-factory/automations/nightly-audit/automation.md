---
displayName: Nightly Dependency & Audit Check
enabled: true
worker: foreman
triggers:
  - provider: schedule
    event: cron_fired
    schedule:
      name: nightly-utc
      cron: "0 3 * * *"
---
Run the nightly security hygiene, dependency audit, and open-issue triage checklist and summarize actionable findings.
