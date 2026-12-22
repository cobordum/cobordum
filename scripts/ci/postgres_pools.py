#!/usr/bin/env python3
"""Run the opt-in PostgreSQL tests and verify which ones actually passed."""

from __future__ import annotations

import os
import re
import sys
from typing import Any

from evidence_lib import counter, redact_secrets, repo_root, run_cmd


TEST_NAME = r"[\w:]*_pools[\w:]*"

# Cargo succeeds even when a test filter matches nothing. A rename or removal
# needs a corresponding inventory update. New passing tests are also recorded.
REQUIRED = frozenset({
    "event_bus::tests::oversized_tool_update_crosses_independent_pools",
    "postgres_transactions_across_independent_pools",
    "resume_cli::postgres_resume_across_independent_cli_pools",
    "model_contracts::usage::reservations::budget_reservations_across_independent_pools",
    "process_contract::machine_api::reservation_across_independent_database_pools",
    "access::access_transactions_across_independent_pools",
    "agent_api::compare_and_swap_across_database_pools",
    "agent_api::controls::claims_are_atomic_across_database_pools",
    "integrations::durable_webhook::postgres_event_and_delivery_visible_across_independent_pools",
    "memory::memory_transactions_across_independent_pools",
    "storage_consistency::cron_contracts::cron_transactions_across_independent_pools",
    "storage_sql::tests::postgres_scoped_reads_use_their_indexes_across_pools",
})


def problems(result: Any) -> list[str]:
    if not isinstance(result, dict) or counter(result, "exit_code") != 0:
        return ["PostgreSQL pool tests did not exit successfully"]
    passed = result.get("passed")
    if not isinstance(passed, list) or not all(isinstance(t, str) and re.fullmatch(TEST_NAME, t) for t in passed):
        return ["Malformed PostgreSQL pool test inventory"]
    if len(set(passed)) != len(passed):
        return ["Duplicate PostgreSQL pool test result"]
    missing = REQUIRED.difference(passed)
    if missing:
        return ["Missing successful PostgreSQL pool tests: " + ", ".join(sorted(missing))]
    return []


def run() -> tuple[dict[str, Any], float, list[str]]:
    env = os.environ.copy()
    url = env.get("COBORDUM_TEST_POSTGRES_URL", "")
    if not url.startswith(("postgres://", "postgresql://")):
        return {}, 0.0, ["Set COBORDUM_TEST_POSTGRES_URL to a disposable database"]
    env.pop("COBORDUM_DATABASE_URL", None)
    for service in ("ACCESS", "MEMORY", "MACHINE"):
        env[f"COBORDUM_TEST_{service}_DATABASE_URL"] = url
    try:
        status, out, err, duration = run_cmd(
            ["cargo", "test", "--locked", "--workspace", "--", "--ignored", "_pools",
             "--test-threads=1", "--format=pretty", "--color=never"],
            cwd=repo_root(), env=env,
        )
    except OSError:
        return {}, 0.0, ["Could not start Cargo for the PostgreSQL pool tests"]
    passed = re.findall(rf"^test ({TEST_NAME}) \.\.\. ok\s*$", out, re.MULTILINE)
    result = {"exit_code": status, "passed": sorted(passed)}
    errors = problems(result)
    if errors:
        # Keep raw Cargo diagnostics out of the evidence artifact.
        print(redact_secrets((out + err).replace(url, "[DATABASE]"))[-4000:], file=sys.stderr)
    else:
        for name in passed:
            print(f"test {name} ... ok")
    return result, duration, errors


if __name__ == "__main__":
    _, _, failures = run()
    for failure in failures:
        print(failure, file=sys.stderr)
    sys.exit(1 if failures else 0)
