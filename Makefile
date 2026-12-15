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

# Cargo builds this binary for the CLI integration tests. Reuse it in the
# shell/Rust comparison. A custom Cargo build layout can override this path.
AGENTTOMO_TEST_CLI ?= $(or $(CARGO_TARGET_DIR),target)/$(if $(CARGO_BUILD_TARGET),$(CARGO_BUILD_TARGET)/)debug/agenttomo-http

# Linux Box tests require cc and the namespace, ptrace, seccomp and networking
# support listed in crates/agenttomo-box/README.md.
test: ## Run Rust unit and integration tests, Playground JS tests and script tests
	cargo test $(WORKSPACE_FLAGS) --tests
	node --test crates/agenttomo-playground/tests/*.test.mjs
	AGENTTOMO_TEST_CLI="$(AGENTTOMO_TEST_CLI)" python3 -B -m unittest discover -s script/tests

test-docker: ## Run Box and Playground Docker tests (Linux, local agenttomo-playground:24.04)
ifeq ($(UNAME_S),Linux)
test-docker: build
	cargo test -p agenttomo-box --test root_overlay -- --ignored --test-threads=1
	cargo test -p agenttomo-playground --test playground -- --ignored --test-threads=1
else
	@echo 'Docker tests require a Linux host.' >&2
	@exit 1
endif

agentkit: ## Build example Go AgentKit binary
	$(MAKE) -C example/agent/agentkit build

docker-playground: ## Build agenttomo-playground:24.04 image
	docker build --pull=false -t agenttomo-playground:24.04 docker/playground

docker-agentdoctor: ## Build agentdoctor:promptfoo-0.127.0 and agentdoctor:latest images
	docker build --pull=false -t agentdoctor:promptfoo-0.127.0 -t agentdoctor:latest docker/agentdoctor
