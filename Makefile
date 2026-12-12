.DEFAULT_GOAL := help

UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Linux)
WORKSPACE_FLAGS := --workspace
else
WORKSPACE_FLAGS := --workspace --exclude agenttomo-box
endif

.PHONY: help build clippy test test-docker agentkit docker-playground docker-agentdoctor

help: ## Show available targets
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z0-9_-]+:.*## / {printf "  %-20s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

build: ## Build workspace binaries (Linux includes agenttomo-box; non-Linux excludes it)
	cargo build $(WORKSPACE_FLAGS)

clippy: ## Run strict Clippy checks across the workspace
	cargo clippy $(WORKSPACE_FLAGS) --all-targets -- -D warnings

test: ## Run Rust unit/CLI tests and Playground JS unit tests
	cargo test $(WORKSPACE_FLAGS) --lib --bins
	cargo test -p agenttomo-http --test cli
	cargo test -p agenttomo --test dashboard
	cargo test -p agenttomo-playground --test cli
ifeq ($(UNAME_S),Linux)
	cargo test -p agenttomo-box --test launcher
endif
	node --test crates/agenttomo-playground/tests/*.test.mjs

test-docker: build ## Run real Docker end-to-end Playground tests
	cargo test -p agenttomo-playground --test playground -- --ignored --test-threads=1

agentkit: ## Build example Go AgentKit binary
	$(MAKE) -C example/agent/agentkit build

docker-playground: ## Build agenttomo-playground:24.04 image
	docker build --pull=false -t agenttomo-playground:24.04 docker/playground

docker-agentdoctor: ## Build agentdoctor:promptfoo-0.127.0 and agentdoctor:latest images
	docker build --pull=false -t agentdoctor:promptfoo-0.127.0 -t agentdoctor:latest docker/agentdoctor
