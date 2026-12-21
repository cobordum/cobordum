.PHONY: dev verify test clippy proofs e2e-ollama k8s-check docker

# Zero-infrastructure local run (embedded SQLite, zero Redis/S3/Nginx)
dev:
	cargo run --bin cobordum -- serve

# Full quality gate: clippy (-D warnings), unit/proptest/integration tests, Z3 formal proofs, K8s kustomize check
verify: clippy test proofs k8s-check

clippy:
	cargo clippy --workspace --all-targets -- -D warnings

test:
	cargo test --workspace -- --skip e2e_ollama_

# Run live end-to-end tests against local Ollama (http://127.0.0.1:11434)
e2e-ollama:
	cargo test --workspace e2e_ollama_ -- --nocapture --test-threads=1

# Run all 36 Z3 SMT-LIB2 formal safety & liveness proofs
proofs:
	./formal/run_proofs.sh

# Validate Kustomize K8s manifests (base, local-kind, production dual-sandbox)
k8s-check:
	kubectl kustomize deploy/k8s/base > /dev/null
	kubectl kustomize deploy/k8s/overlays/local-kind > /dev/null
	kubectl kustomize deploy/k8s/overlays/production > /dev/null
	@echo "K8s Kustomize manifests validated OK"

docker:
	docker build -t cobordum:latest .
