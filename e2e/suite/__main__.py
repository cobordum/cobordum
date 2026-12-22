import argparse
import concurrent.futures
import importlib
import sys
import threading
import time
import traceback
from http.server import ThreadingHTTPServer

import yaml

from . import API, FORGEJO, OPENOBSERVE, PASSWORD, RAUTHY, ROOT, USER, Harness, eventually, request

CASES = ("rauthy", "sign_in", "openobserve", "forgejo", "machines")


def timed(name, spec):
    started = time.monotonic()
    try:
        importlib.import_module(f"e2e.suite.{name}").run(spec)
        return name, time.monotonic() - started, None
    except Exception:  # Report every case, then fail the run.
        return name, time.monotonic() - started, traceback.format_exc()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cases", nargs="*", default=CASES)
    cases = parser.parse_args().cases
    with (ROOT / "api/openapi/openapi.yaml").open(encoding="utf-8") as file:
        spec = yaml.load(file, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
    server = ThreadingHTTPServer(("0.0.0.0", 9000), Harness)
    server.calls, server.next_tool = 0, {}
    server.waiting, server.release = threading.Event(), threading.Event()
    threading.Thread(target=server.serve_forever, daemon=True).start()
    for name, url, login in (("Cobordum", f"http://{API}/healthz", None),
                             ("Rauthy", RAUTHY + "/.well-known/openid-configuration", None),
                             ("OpenObserve", OPENOBSERVE + "/streams", (USER, PASSWORD)),
                             ("Forgejo", FORGEJO + "/version", None)):
        eventually(name, lambda: request(url, basic=login)[0] == 200, 60)
    with concurrent.futures.ThreadPoolExecutor(len(cases)) as pool:
        results = list(pool.map(lambda name: timed(name, spec), cases))
    for name, seconds, error in results:
        print(f"{'FAIL' if error else 'ok  '} {name} ({seconds:.1f}s)" + (f"\n{error}" if error else ""))
    sys.exit(any(error for _, _, error in results))


if __name__ == "__main__":
    main()
