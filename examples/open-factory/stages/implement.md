# Implementation Stage

Output the complete inline Rust patch and unit test cases directly in your response (under 220 words, no external file writes or shell commands required):
- Keep domain logic pure and side-effect-free.
- Include the complete handler/struct snippet returning exact JSON fields with zero secret or stack trace leakage.
- Include concrete unit/regression test functions verifying the 200 OK shape, 503 DB-down error redaction, and absence of credentials.
