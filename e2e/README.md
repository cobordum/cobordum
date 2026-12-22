# End-to-end tests

The suite runs the production image with split `api`, `worker` and `maintenance` roles next to real services. It uses only Docker and Python 3.9 or later on the host.

```sh
make e2e                                   # build the image, run every case
python3 e2e/run.py forgejo machines        # selected cases
python3 e2e/run.py --image cobordum:e2e    # test an existing image
python3 e2e/run.py --keep                  # leave the stack running for inspection
make e2e-kubernetes                        # the same cases on a new kind cluster
```

| Case | Real service | What it proves |
| :--- | :--- | :--- |
| `rauthy` | [Rauthy](https://github.com/sebadob/rauthy) | An MCP server sign-in with client metadata, PKCE, consent, issuer and resource checks. The agent then calls a tool with the issued token. |
| `sign_in` | Rauthy | A browser signs in to Cobordum through the provider and gets the same account every time. Another browser cannot use its answer, and a code works once. |
| `openobserve` | [OpenObserve](https://github.com/openobserve/openobserve) | Agent traces arrive over OTLP with basic and header authentication and can be queried. |
| `forgejo` | [Forgejo](https://forgejo.org) | Signed push and pull request webhooks reach the subscribed agent once. Badly signed copies do not. An access token lists repositories. |
| `machines` | Docker Engine (nested) | A pool sandbox starts, its daemon connects to the API and a separate worker runs commands in it. |

## Kubernetes

`make e2e-kubernetes` needs [kind](https://kind.sigs.k8s.io) and `kubectl`. Set `KIND` to use a binary outside `PATH`. The runner creates its own cluster and kubeconfig and passes both explicitly to every command. It never reads or changes your kubeconfig.

It applies [the `local-kind` overlay](../deploy/k8s/overlays/local-kind) with the shipped replicas, security contexts and network policies, runs every case and then checks that:

- only a namespace labeled for scraping reaches the metrics port of each role,
- the running installation can switch to [dual-sandbox workers](../deploy/k8s/dual-sandbox) and still run a command in a sandbox,
- each worker zone reaches only its permitted targets.

The third-party services run in a separate namespace. An [explicit egress policy](services/kubernetes.yaml) opens them to Cobordum, because the shipped policy allows only HTTPS and the installation's own pods.

## Isolation

In Compose, all containers share one private network without published ports. Each run uses its own Compose project and removes its containers and volumes afterwards. The nested Engine needs a privileged container, so use a Docker host that you trust with that. The credentials in this directory are public fixtures. Never reuse them.

The model is a scripted mock in the test driver. Use `make e2e-ollama` to test against a real model.

On GitHub, the optional `e2e.yml` workflow runs both. Start it by hand, or add the `e2e` label to a pull request. It never blocks the CI gate.
