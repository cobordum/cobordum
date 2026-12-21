---
name: rust-tdd
description: Worker-scoped Rust test-driven development checklist for the implementer.
---
# Rust TDD Checklist

1. Write failing unit and negative-case tests first.
2. Avoid `unsafe`, `.unwrap()`, and `.expect()` in production code.
3. Run `cargo fmt --all -- --check`, `cargo clippy -- -D warnings`, and `cargo test`.
