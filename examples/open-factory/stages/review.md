# Security & Quality Review Stage

Audit the proposed inline Rust code snippet and unit test cases from the implement stage against the specification (keep your response under 150 words, no tool calls required):
- Note: Inline code snippets and inline test functions in the conversation ARE the complete expected deliverable for this stage (do NOT request live shell output, git diffs, or filesystem files).
- Verify that the inline code snippet and tests cover the endpoint contract, 200/503 responses, and zero credential or stack trace leakage.
- If the inline snippet and tests cover those invariants with no concrete security flaw, end your response with `VERDICT: pass` (and do not include the word `changes_requested`).
- Only if the inline snippet contains an actual security bug (e.g. credential leak, panic, SQL injection) or omits the endpoint/tests entirely, end with `VERDICT: changes_requested`.
