.DEFAULT_GOAL := help

.PHONY: help build clippy test test-docker agentkit docker-playground docker-agentdoctor

help: ## Show available targets
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z0-9_-]+:.*## / {printf "  %-20s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

build: ## Build workspace binaries (agenttomo-box, agenttomo-http, agenttomo-playground)
	cargo build --workspace

clippy: ## Run strict Clippy checks across the workspace
	cargo clippy --workspace --all-targets -- -D warnings

test: ## Run Rust unit/CLI tests and Playground JS unit tests
	cargo test --workspace --lib --bins
	cargo test -p agenttomo-http --test cli
	cargo test -p agenttomo-playground --test cli
	cargo test -p agenttomo-box --test launcher
	node --test crates/agenttomo-playground/tests/*.test.mjs

test-docker: build ## Run real Docker end-to-end Playground tests
	cargo test -p agenttomo-playground --test playground -- --ignored --test-threads=1

agentkit: ## Build example Go AgentKit binary
	$(MAKE) -C example/agent/agentkit build

docker-playground: ## Build agenttomo-playground:24.04 image
	docker build --pull=false -t agenttomo-playground:24.04 docker/playground

docker-agentdoctor: ## Build agentdoctor:promptfoo-0.127.0 and agentdoctor:latest images
	docker build --pull=false -t agentdoctor:promptfoo-0.127.0 -t agentdoctor:latest docker/agentdoctor
