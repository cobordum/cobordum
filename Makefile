.PHONY: dev verify fmt-check test clippy proofs k8s-check e2e-ollama docker evidence-test evidence

# Zero-infrastructure local run (embedded SQLite, zero Redis/S3/Nginx)
dev:
	cargo run --bin cobordum -- serve

# Full quality gate: rustfmt, clippy (-D warnings), unit/proptest/integration tests, Z3 formal proofs, K8s kustomize check
verify: fmt-check clippy test proofs k8s-check

fmt-check:
	cargo fmt --all -- --check

clippy:
	cargo clippy --workspace --all-targets -- -D warnings

test:
	cargo test --workspace -- --skip e2e_ollama_

# Run live end-to-end tests against local Ollama (http://127.0.0.1:11434)
e2e-ollama:
	cargo test --workspace e2e_ollama_ -- --nocapture --test-threads=1

# Run all 55 Z3 SMT-LIB2 formal safety & liveness proofs across 8 proof files
proofs:
	./formal/run_proofs.sh

# Validate Kustomize K8s manifests (base, local-kind, production dual-sandbox, Gateway API) & zero-Nginx contract
k8s-check:
	kubectl kustomize deploy/k8s/base > /dev/null
	kubectl kustomize deploy/k8s/overlays/local-kind > /dev/null
	kubectl kustomize deploy/k8s/overlays/production > /dev/null
	kubectl kustomize deploy/k8s/overlays/gateway-api > /dev/null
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
