#!/usr/bin/env python3
"""Run the end-to-end suite on a disposable Docker Compose stack or kind cluster.

Uses the selected Docker context (or DOCKER_HOST). Every resource belongs to one
uniquely named Compose project or kind cluster, which is removed afterwards.
"""

import argparse
import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE, DRIVER, SANDBOX = "cobordum:e2e", "cobordum-e2e-driver:local", "cobordum-e2e-sandbox:local"
USER, PASSWORD = "e2e", "E2e-local-only-1"
FORGEJO_USER = ("forgejo", "admin", "user", "create", "--admin", "--username", USER, "--password", PASSWORD,
                "--email", "e2e@example.test", "--must-change-password=false")
# A blocked connection times out. A refused one passed every network policy.
PROBE = """import socket, sys
try:
    socket.create_connection((sys.argv[1], int(sys.argv[2])), 3).close()
except ConnectionRefusedError:
    pass"""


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


class Compose:
    def __init__(self, image):
        self.name = "cobordum-e2e-" + secrets.token_hex(3)
        self.env = {**os.environ, "COBORDUM_E2E_IMAGE": image, "COBORDUM_E2E_DRIVER": DRIVER}
        self.base = ("docker", "compose", "-p", self.name, "-f", "e2e/compose.yaml", "--profile", "test")

    def start(self):
        run(*self.base, "up", "-d", "--scale", "driver=0", env=self.env)

    def inside(self, service):
        return (*self.base, "exec", "-T", service)

    def suite(self, cases):
        return subprocess.run([*self.base, "run", "--rm", "-T", "driver", *cases], cwd=ROOT, env=self.env).returncode == 0

    def logs(self):
        subprocess.run([*self.base, "logs", "--no-color", "--tail", "60", "api", "worker", "maintenance"],
                       cwd=ROOT, env=self.env)

    def stop(self):
        subprocess.run([*self.base, "down", "-v", "--remove-orphans", "-t", "5"],
                       cwd=ROOT, env=self.env, capture_output=True)


class Kind:
    """The shipped manifests on a private cluster. Never reads the user's kubeconfig."""

    def __init__(self, image):
        self.name = "cobordum-e2e-" + secrets.token_hex(3)
        self.image = image
        self.kind = os.environ.get("KIND", "kind")
        self.directory = tempfile.TemporaryDirectory(prefix=self.name)
        self.config = str(Path(self.directory.name) / "kubeconfig")
        self.env = {**os.environ, "KUBECONFIG": self.config}
        self.kubectl = ("kubectl", "--kubeconfig", self.config, "--context", f"kind-{self.name}")

    def start(self):
        run(self.kind, "create", "cluster", "--name", self.name, "--kubeconfig", self.config,
            "--config", "e2e/k8s/kind.yaml", "--wait", "120s", env=self.env)
        if self.image != IMAGE:
            run("docker", "tag", self.image, IMAGE)
        run(self.kind, "load", "docker-image", "--name", self.name, IMAGE, DRIVER, env=self.env)
        # A Service with a fixed address must exist before another can take it at random.
        run(*self.kubectl, "apply", "-k", "e2e/k8s/direct", env=self.env)
        run(*self.kubectl, "-n", "cobordum-e2e", "run", "driver", f"--image={DRIVER}", "--labels=app=driver",
            "--restart=Never", "--command", "--", "sleep", "3600", env=self.env)
        run(*self.kubectl, "-n", "cobordum", "wait", "--for=condition=complete", "job/cobordum-migrate",
            "--timeout=240s", env=self.env)
        for namespace in ("cobordum-e2e", "cobordum"):
            self.settle(namespace)

    def settle(self, namespace):
        for name in subprocess.check_output([*self.kubectl, "-n", namespace, "get", "deployments", "-o", "name"],
                                            env=self.env, text=True).split():
            run(*self.kubectl, "-n", namespace, "rollout", "status", name, "--timeout=240s",
                env=self.env, stdout=subprocess.DEVNULL)

    def inside(self, service):
        target = service if service == "driver" else f"deploy/{service}"
        return (*self.kubectl, "-n", "cobordum-e2e", "exec", "-i", target, "--")

    def suite(self, cases):
        return self.drive(cases) and self.metrics("api", "worker", "maintenance") and self.dual_sandbox()

    def drive(self, cases):
        return subprocess.run([*self.inside("driver"), "python", "-u", "-m", "e2e.suite", *cases],
                              cwd=ROOT, env=self.env).returncode == 0

    def reachable(self, host, port, inside=None):
        return subprocess.run([*(inside or self.inside("driver")), "python", "-c", PROBE, host, str(port)],
                              env=self.env, capture_output=True).returncode == 0

    def metrics(self, *names):
        """Metrics of every pod must be closed to other namespaces and open to a labeled one."""
        listed = json.loads(subprocess.check_output(
            [*self.kubectl, "-n", "cobordum", "get", "pods", "-o", "json", "-l",
             f"app.kubernetes.io/name in ({','.join('cobordum-' + name for name in names)})"], env=self.env))
        pods = {pod["status"]["podIP"]: pod["metadata"]["labels"]["app.kubernetes.io/name"]
                for pod in listed["items"] if "deletionTimestamp" not in pod["metadata"]}
        label = (*self.kubectl, "label", "namespace", "cobordum-e2e")
        leaked = {pods[ip] for ip in pods if self.reachable(ip, 9090)}
        run(*label, "cobordum.io/metrics-scrape=true", env=self.env, stdout=subprocess.DEVNULL)
        deadline = time.monotonic() + 20
        while (missing := {pods[ip] for ip in pods if not self.reachable(ip, 9090)}) and time.monotonic() < deadline:
            time.sleep(1)
        run(*label, "cobordum.io/metrics-scrape-", env=self.env, stdout=subprocess.DEVNULL)
        passed = set(pods.values()) == {f"cobordum-{name}" for name in names} and not leaked and not missing
        print(f"{'ok  ' if passed else 'FAIL'} metrics ({len(pods)} pods of {', '.join(names)}; "
              f"open to anyone: {sorted(leaked)}, closed to a scraper: {sorted(missing)})")
        return passed

    def dual_sandbox(self):
        """Switch the running installation to split workers, then repeat the sandbox case."""
        run(*self.kubectl, "apply", "-k", "e2e/k8s/dual", env=self.env, stdout=subprocess.DEVNULL)
        run(*self.kubectl, "-n", "cobordum", "delete", "hpa", "cobordum-worker", env=self.env, stdout=subprocess.DEVNULL)
        # Pods read the ConfigMap only when they start.
        run(*self.kubectl, "-n", "cobordum", "rollout", "restart", "deployment", env=self.env, stdout=subprocess.DEVNULL)
        self.settle("cobordum")
        print("dual sandbox:", flush=True)
        return self.drive(["machines", "rauthy"]) and self.metrics("llm-worker", "exec-worker") and self.zones()

    def zones(self):
        """Try each worker zone's network from a pod that carries its label."""
        api, model, forgejo = ("172.30.77.2", 8000), ("172.30.77.20", 9000), ("172.30.77.11", 3000)
        reached, passed = {}, True
        for zone, allowed in (("llm-sandbox", {api, model}), ("exec-sandbox", {api})):
            pod = {"apiVersion": "v1", "kind": "Pod",
                   "metadata": {"name": f"probe-{zone}", "labels": {"cobordum.io/zone": zone}},
                   "spec": {"automountServiceAccountToken": False,
                            "securityContext": {"runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}},
                            "containers": [{"name": "probe", "image": DRIVER, "command": ["sleep", "600"],
                                            "securityContext": {"allowPrivilegeEscalation": False,
                                                                "capabilities": {"drop": ["ALL"]}}}]}}
            run(*self.kubectl, "-n", "cobordum", "apply", "-f", "-", input=json.dumps(pod).encode(),
                env=self.env, stdout=subprocess.DEVNULL)
            run(*self.kubectl, "-n", "cobordum", "wait", "--for=condition=ready", f"pod/probe-{zone}",
                "--timeout=60s", env=self.env, stdout=subprocess.DEVNULL)
            inside = (*self.kubectl, "-n", "cobordum", "exec", f"probe-{zone}", "--")
            names = {api: "api", model: "model", forgejo: "forgejo"}
            for _ in range(5):  # A new pod's policies take a moment to apply.
                opened = {target for target in names if self.reachable(*target, inside=inside)}
                if opened == allowed:
                    break
                time.sleep(2)
            passed = passed and opened == allowed
            reached[zone] = sorted(names[target] for target in opened)
        print(f"{'ok  ' if passed else 'FAIL'} zones (reachable: {reached})")
        return passed

    def logs(self):
        for namespace in ("cobordum", "cobordum-e2e"):
            subprocess.run([*self.kubectl, "-n", namespace, "get", "pods,events", "--sort-by=.metadata.creationTimestamp"],
                           env=self.env)
        for name in ("api", "worker", "llm-worker", "exec-worker", "maintenance"):
            subprocess.run([*self.kubectl, "-n", "cobordum", "logs", "--prefix", "--tail=40", "-l",
                            f"app.kubernetes.io/name=cobordum-{name}"], env=self.env)

    def stop(self):
        subprocess.run([self.kind, "delete", "cluster", "--name", self.name, "--kubeconfig", self.config],
                       env=self.env, capture_output=True)
        self.directory.cleanup()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cases", nargs="*", help="rauthy, openobserve, forgejo or machines (default: all)")
    parser.add_argument("--kubernetes", action="store_true", help="use the shipped manifests on a new kind cluster")
    parser.add_argument("--image", help="test an existing Cobordum image instead of building one")
    parser.add_argument("--keep", action="store_true", help="leave the stack running for inspection")
    args = parser.parse_args()
    stack = (Kind if args.kubernetes else Compose)(build(args.image))
    passed = False
    try:
        stack.start()
        retry("creating the Forgejo user", *stack.inside("forgejo"), *FORGEJO_USER, env=stack.env)
        retry("starting the nested Engine", *stack.inside("engine"), "docker", "info", env=stack.env)
        with subprocess.Popen(["docker", "save", SANDBOX], stdout=subprocess.PIPE) as saved:
            run(*stack.inside("engine"), "docker", "load", "-q", stdin=saved.stdout, env=stack.env)
        passed = stack.suite(args.cases)
    finally:
        if not passed:
            stack.logs()
        if args.keep:
            print(f"kept {stack.name}" + (f" with kubeconfig {stack.config}" if args.kubernetes else ""))
            if args.kubernetes:
                stack.directory._finalizer.detach()
        else:
            stack.stop()
    sys.exit(not passed)


if __name__ == "__main__":
    main()
