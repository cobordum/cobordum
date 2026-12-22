.PHONY: dev e2e e2e-kubernetes postgres-test api-contracts verify fmt-check test clippy proofs review k8s-check e2e-ollama docker evidence-test evidence

# Zero-infrastructure local run (embedded SQLite, zero Redis/S3/Nginx)
dev:
	cargo run --bin cobordum -- serve

# Full quality gate: rustfmt, clippy (-D warnings), unit/proptest/integration tests, Z3 formal proofs, K8s kustomize check
verify: fmt-check clippy test review k8s-check evidence-test

fmt-check:
	cargo fmt --all -- --check

clippy:
	cargo clippy --locked --workspace --all-targets -- -D warnings

test:
	cargo test --locked --workspace -- --skip e2e_ollama_

# Use only a disposable database. Do not inherit the deployment connection.
postgres-test:
	python3 scripts/ci/postgres_pools.py

# Run in a Python environment containing review/requirements.txt.
api-contracts:
	cargo build --locked -p cobordum-cli
	@dir=$$(cargo metadata --locked --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])') && \
	python3 review/http_contracts.py --binary "$$dir/debug/cobordum"

# Run the end-to-end suite on a disposable Docker Compose stack (Rauthy, OpenObserve, Forgejo, PostgreSQL, Docker Engine)
e2e:
	python3 e2e/run.py

# Run the same suite with the shipped manifests on a disposable kind cluster
e2e-kubernetes:
	python3 e2e/run.py --kubernetes

# Run live end-to-end tests against local Ollama (http://127.0.0.1:11434)
e2e-ollama:
	cargo test --locked -p cobordum-cli --test e2e_ollama_live -- --include-ignored --nocapture --test-threads=1

# Run the Z3 SMT-LIB2 model checks
proofs:
	./formal/run_proofs.sh

# Exercise the compiled Rust policy functions against the SMT definitions.
review: proofs
	python3 review/verify.py

# Validate Kustomize K8s manifests (base, local-kind, production dual-sandbox, Gateway API) & zero-Nginx contract
k8s-check:
	kubectl kustomize deploy/k8s/base > /dev/null
	kubectl kustomize deploy/k8s/overlays/local-kind > /dev/null
	kubectl kustomize deploy/k8s/overlays/production > /dev/null
	kubectl kustomize deploy/k8s/overlays/gateway-api > /dev/null
	kubectl kustomize e2e/k8s/direct > /dev/null
	kubectl kustomize e2e/k8s/dual > /dev/null
	! kubectl kustomize deploy/k8s/base | grep -qi 'nginx\.ingress\.kubernetes\.io'
	! kubectl kustomize deploy/k8s/overlays/gateway-api | grep -q 'kind: Ingress'
	kubectl kustomize deploy/k8s/overlays/gateway-api | grep -q 'kind: HTTPRoute'
	@echo "K8s Kustomize manifests validated OK (zero Nginx coupling, Gateway API verified)"

docker:
	docker build -t cobordum:latest .

# Run self-tests for the fail-closed CI/CD evidence harness (Python 3 stdlib only)
evidence-test:
	python3 -m unittest discover -s scripts/ci -p 'test_*.py' -v

# Run local fail-closed evidence verification suite -> target/evidence/evidence-manifest.json & SUMMARY.md
evidence: evidence-test
	./scripts/ci/run_local_evidence.sh
