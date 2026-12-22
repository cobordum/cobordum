#!/usr/bin/env python3
"""Run the end-to-end suite on a disposable Docker Compose stack.

Uses the selected Docker context (or DOCKER_HOST). Every resource belongs to one
uniquely named Compose project, which is removed afterwards.
"""

import argparse
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE, DRIVER, SANDBOX = "cobordum:e2e", "cobordum-e2e-driver:local", "cobordum-e2e-sandbox:local"
USER, PASSWORD = "e2e", "E2e-local-only-1"


def run(*args, **options):
    return subprocess.run(args, cwd=ROOT, check=True, **options)


def build(image):
    if not image:
        image = IMAGE
        run("docker", "buildx", "build", "--load", "-t", image, ".")
    jobs = [subprocess.Popen(["docker", "buildx", "build", "-q", "--load", "-f", f"e2e/{name}.Dockerfile",
                              "-t", tag, *extra, "."], cwd=ROOT, stdout=subprocess.DEVNULL)
            for name, tag, extra in (("driver", DRIVER, []),
                                     ("sandbox", SANDBOX, ["--build-arg", f"COBORDUM_IMAGE={image}"]))]
    if any([job.wait() for job in jobs]):
        raise SystemExit("could not build the e2e images")
    return image


def retry(what, *args, seconds=60, **options):
    deadline = time.monotonic() + seconds
    while (done := subprocess.run(args, cwd=ROOT, capture_output=True, **options)).returncode:
        if time.monotonic() > deadline:
            raise SystemExit(f"{what} failed: {done.stderr.decode()[-500:]}")
        time.sleep(0.5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cases", nargs="*", help="rauthy, openobserve, forgejo or machines (default: all)")
    parser.add_argument("--image", help="test an existing Cobordum image instead of building one")
    parser.add_argument("--keep", action="store_true", help="leave the stack running for inspection")
    args = parser.parse_args()
    image = build(args.image)
    project = "cobordum-e2e-" + secrets.token_hex(3)
    env = {**os.environ, "COBORDUM_E2E_IMAGE": image, "COBORDUM_E2E_DRIVER": DRIVER}
    compose = ("docker", "compose", "-p", project, "-f", "e2e/compose.yaml", "--profile", "test")
    passed = False
    try:
        run(*compose, "up", "-d", "--scale", "driver=0", env=env)
        retry("creating the Forgejo user", *compose, "exec", "-T", "forgejo", "forgejo", "admin", "user", "create",
              "--admin", "--username", USER, "--password", PASSWORD, "--email", "e2e@example.test",
              "--must-change-password=false", env=env)
        retry("starting the nested Engine", *compose, "exec", "-T", "engine", "docker", "info", env=env)
        with subprocess.Popen(["docker", "save", SANDBOX], stdout=subprocess.PIPE) as saved:
            run(*compose, "exec", "-T", "engine", "docker", "load", "-q", stdin=saved.stdout, env=env)
        passed = subprocess.run([*compose, "run", "--rm", "-T", "driver", *args.cases], cwd=ROOT, env=env).returncode == 0
    finally:
        if not passed:
            subprocess.run([*compose, "logs", "--no-color", "--tail", "60", "api", "worker", "maintenance"], cwd=ROOT, env=env)
        if args.keep:
            print(f"kept Compose project {project}")
        else:
            subprocess.run([*compose, "down", "-v", "--remove-orphans", "-t", "5"], cwd=ROOT, env=env, capture_output=True)
    sys.exit(not passed)


if __name__ == "__main__":
    main()
