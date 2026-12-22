"""Compatibility and rollback checks using only disposable local installations."""

import contextlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile

from . import check


def check_legacy_profile(api, project, profile_id):
    if api.database is None:
        return
    with contextlib.closing(sqlite3.connect(api.database, isolation_level=None)) as db:
        original = db.execute("SELECT payload FROM resources WHERE kind='agent_profile' AND id=?",
                              (profile_id,)).fetchone()[0]
        old = {**json.loads(original), "name": "legacy" * 12}
        update = "UPDATE resources SET name=?, payload=? WHERE kind='agent_profile' AND id=?"
        db.execute(update, (old["name"], json.dumps(old), profile_id))
        try:
            agent = api.call("createAgent", {"profile": profile_id}, **project)["agent"]
            check(agent["name"] == profile_id, "legacy profile did not get a bounded display name")
            check(api.call("getAgent", agentID=agent["id"], **project)["agent"]["name"] == profile_id,
                  "stored legacy display name changed")
            api.call("archiveAgent", agentID=agent["id"], **project)
        finally:
            db.execute(update, (json.loads(original)["name"], original, profile_id))


def check_provider_provisioning(binary, mock):
    """A provider write failure must roll back both rows of its new credential."""
    with tempfile.TemporaryDirectory() as work:
        env = {"HOME": work, "PATH": os.environ.get("PATH", ""),
               "COBORDUM_DATABASE_URL": "sqlite://providers.db?mode=rwc",
               "REVIEW_KEY": "fixture-value-only"}

        def run(*args, success=True):
            out = subprocess.run([binary, *args], env=env, cwd=work, timeout=30, capture_output=True)
            check((out.returncode == 0) == success, f"unexpected status for {args[0]} ({out.returncode})")
            check(env["REVIEW_KEY"].encode() not in out.stdout + out.stderr, "fixture value was printed")

        def launch(key, swarm=False, success=True):
            agent = {"version": "v1", "instruction": "Respond",
                     "model": {"provider_config": key, "name": "sample"}}
            file = Path(work) / "definition.json"
            if swarm:
                provider = {"api_format": "ollama-native", "base_url": mock,
                            "auth_kind": "bearer", "api_key_env": "REVIEW_KEY"}
                file.write_text(json.dumps({"version": "v1", "name": "fixture",
                                           "providers": {key: provider}, "entrypoint": "agent",
                                           "agents": {"agent": {"config": agent}}}))
                run("swarm", "run", str(file), "-m", "test", "--json", success=success)
            else:
                file.write_text(json.dumps(agent))
                run("run", str(file), "-m", "test", "--json", "--provider-url", mock,
                    "--api-key-env", "REVIEW_KEY", success=success)

        run("migrate")
        with contextlib.closing(sqlite3.connect(Path(work) / "providers.db", isolation_level=None)) as db:
            def rows():
                return db.execute("""SELECT id, kind, payload FROM resources WHERE kind IN
                    ('secret', 'secret_version', 'model_provider_config') ORDER BY id""").fetchall()

            for operation, key in [("INSERT", "first"), ("UPDATE", "second")]:
                if operation == "UPDATE":
                    launch(key)
                before = rows()
                db.execute(f"""CREATE TRIGGER reject_provider BEFORE {operation} ON resources
                    WHEN NEW.kind = 'model_provider_config'
                    BEGIN SELECT RAISE(ABORT, 'simulated provider write failure'); END""")
                try:
                    launch(key, success=False)
                    check(rows() == before, f"{operation} left an unlinked credential or changed a provider")
                finally:
                    db.execute("DROP TRIGGER reject_provider")
                # The exact request must succeed once the write fault clears.
                # A fixture rejected before reaching the transaction would
                # otherwise also appear to leave the catalog unchanged.
                launch(key)
                previous = {row[0] for row in before if row[1] == "secret"}
                linked = db.execute("SELECT payload FROM resources WHERE kind='model_provider_config' AND name=?",
                                    (key,)).fetchone()
                sid = json.loads(linked[0])["credential_secret_id"]
                fresh = {row[0] for row in rows() if row[1] == "secret"} - previous
                check(fresh == {sid}, f"{operation} retry failed to link exactly one credential")
            for swarm, letter in [(False, "x"), (True, "y")]:
                name = letter * 64
                launch(name, swarm=swarm)
                provider = db.execute("SELECT payload FROM resources WHERE kind='model_provider_config' AND name=?",
                                      (name,)).fetchone()
                sid = json.loads(provider[0])["credential_secret_id"]
                secret = db.execute("SELECT name, payload FROM resources WHERE kind='secret' AND id=?",
                                    (sid,)).fetchone()
                check(0 < len(secret[0]) <= 64 and json.loads(secret[1])["metadata"]["provider"] == name,
                      "generated credential display name lost its provider binding")
