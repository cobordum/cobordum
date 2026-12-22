# End-to-end tests

The suite runs the production image with split `api`, `worker` and `maintenance` roles next to real services. It uses only Docker and Python 3.9 or later on the host.

```sh
make e2e                                   # build the image, run every case
python3 e2e/run.py forgejo machines        # selected cases
python3 e2e/run.py --image cobordum:e2e    # test an existing image
python3 e2e/run.py --keep                  # leave the stack running for inspection
```

| Case | Real service | What it proves |
| :--- | :--- | :--- |
| `rauthy` | [Rauthy](https://github.com/sebadob/rauthy) | An MCP server sign-in with client metadata, PKCE, consent, issuer and resource checks. The agent then calls a tool with the issued token. |
| `openobserve` | [OpenObserve](https://github.com/openobserve/openobserve) | Agent traces arrive over OTLP with basic and header authentication and can be queried. |
| `forgejo` | [Forgejo](https://forgejo.org) | Signed push and pull request webhooks reach the subscribed agent once. Badly signed copies do not. An access token lists repositories. |
| `machines` | Docker Engine (nested) | A pool sandbox starts, its daemon connects to the API and a separate worker runs commands in it. |

All containers share one private network without published ports. Each run uses its own Compose project and removes its containers and volumes afterwards. The nested Engine needs a privileged container, so use a Docker host that you trust with that. The credentials in this directory are public fixtures. Never reuse them.

The model is a scripted mock in the test driver. Use `make e2e-ollama` to test against a real model.
