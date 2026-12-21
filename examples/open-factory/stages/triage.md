# Triage Stage

Assess the incoming task concisely (under 100 words, no tool calls required) and select exactly one classification:
- `needs_spec`: feature or architecture change needing an explicit specification and human approval gate.
- `direct_fix`: small, isolated bug fix.
- `out_of_scope`: invalid, duplicate, or out-of-scope request.

End your response with `VERDICT: <classification>` using only your chosen classification.
