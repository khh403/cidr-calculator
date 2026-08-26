# Makefile for cidr-calculator.
#
# Design notes
#   * Cross-compiles to macOS + Linux (amd64/arm64) as fully static binaries.
#   * CGO_ENABLED=0 on every *build* target so cross-compilation works on a bare
#     host with no C toolchain. This project is pure stdlib — it gains nothing
#     from cgo, and disabling it is what makes GOOS/GOARCH switching painless.
#     The race-test target intentionally leaves CGO at the default: the race
#     detector is implemented on top of cgo and fails when CGO_ENABLED=0. It also
#     passes -tags netgo so the pure-Go resolver is used: on some toolchains
#     (macOS 26 / Xcode 21 + Go 1.22) the cgo-backed net package conflicts with
#     the race runtime's linker. netgo keeps cgo enabled (so the race detector
#     still runs) while sidestepping that path. The package is single-threaded
#     with no shared state, so the race detector is a guard rail here, not a
#     correctness dependency.
#   * Release binaries are stripped (-s -w) and path-trimmed (-trimpath) for
#     small, reproducible artifacts. No runtime cost for a CLI that exposes no
#     symbol/debug API.
#
# Common usage
#   make                       # show targets
#   make build                 # native binary -> ./cidr
#   make run ARGS=10.0.0.0/24  # run without building a binary
#   make build-all             # every os/arch into dist/
#   make linux-arm64           # one matrix entry -> dist/cidr-linux-arm64
#   make check                 # fmt + vet + race tests (the pre-merge gate)

BINARY  := cidr
CMD     := ./cmd/cidr
DIST    := dist

# Source files drive incremental builds. `find` is portable; make's wildcard
# does not recurse with `**` on GNU Make 3.81, so we avoid it.
SOURCES := $(shell find . -type f -name '*.go' -not -path './$(DIST)/*' 2>/dev/null)

# Release flags. -s strips the symbol table, -w strips DWARF. Smaller binaries,
# no behavior change. -trimpath removes absolute build paths for reproducibility.
LDFLAGS   := -s -w
GOFLAGS   := -trimpath
BUILD_ENV := CGO_ENABLED=0

# Cross-compile matrix: each entry is GOOS/GOARCH. Add windows/amd64, freebsd/...
# by appending here — the template below generates the targets automatically.
TARGETS := darwin/amd64 darwin/arm64 linux/amd64 linux/arm64

.DEFAULT_GOAL := help

##@ Tooling

.PHONY: help
help: ## Show available targets
	@awk 'BEGIN { \
		FS = ":.*##"; \
		printf "Usage:\n  make <target> [ARGS=...]\n\nTargets:\n"; \
	} \
	/^##@/ { printf "\n%s\n", substr($$0, 5) } \
	/^[a-zA-Z_-]+:.*?##/ { printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

.PHONY: fmt
fmt: ## Format Go sources (gofmt + goimports)
	@gofmt -w .
	@goimports -w .

.PHONY: fmt-check
fmt-check: ## Verify sources are formatted (CI gate, no writes)
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then printf "gofmt needed:\n%s\n" "$$out"; exit 1; fi
	@out=$$(goimports -l .); if [ -n "$$out" ]; then printf "goimports needed:\n%s\n" "$$out"; exit 1; fi

.PHONY: vet
vet: ## Run go vet
	go vet ./...

.PHONY: lint
lint: ## Run golangci-lint (install separately if missing)
	golangci-lint run ./...

.PHONY: test
test: ## Run tests
	go test ./...

.PHONY: test-race
test-race: ## Run tests with the race detector (requires cgo; uses netgo)
	go test -race -tags netgo ./...

.PHONY: bench
bench: ## Run benchmarks with allocation stats
	go test -bench=. -benchmem ./...

.PHONY: cover
cover: ## Generate a coverage report (cover.out)
	go test -race -tags netgo -coverprofile=cover.out ./...
	@go tool cover -func=cover.out | tail -1

.PHONY: check
check: fmt-check vet test-race ## Full pre-merge gate (fmt + vet + race tests)

##@ Build

.PHONY: build
build: ## Build the native binary -> ./cidr
	$(BUILD_ENV) go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $(BINARY) $(CMD)

.PHONY: run
run: ## Run via go run; pass ARGS="10.0.0.0/24"
	go run $(CMD) $(ARGS)

# Aggregate of every cross-compile artifact. `make build-all` builds them all.
CROSS_ARTIFACTS := $(addprefix $(DIST)/$(BINARY)-, $(subst /,-,$(TARGETS)))

.PHONY: build-all cross
build-all: cross ## Build every os/arch in the matrix into dist/
cross: $(CROSS_ARTIFACTS)

# Generate, per GOOS/GOARCH entry, a real file target (dist/cidr-<os>-<arch>)
# plus a phony alias (e.g. `make linux-arm64`). The alias is what users type;
# the file target is what make tracks for incremental rebuilds.
#
# `$(1)` is the matrix entry (e.g. darwin/amd64). `$(subst /,-,$(1))` yields
# darwin-amd64. `$$@`/`$$<` are doubled so they survive $(call) expansion and
# become the rule's automatic variables.
define build_target
$(DIST)/$(BINARY)-$(subst /,-,$(1)): $(SOURCES) go.mod
	@mkdir -p $(DIST)
	$(BUILD_ENV) GOOS=$(firstword $(subst /, ,$(1))) GOARCH=$(lastword $(subst /, ,$(1))) \
		go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $$@ $(CMD)

$(subst /,-,$(1)): $(DIST)/$(BINARY)-$(subst /,-,$(1))
	@echo "built $$<"
endef

$(foreach t,$(TARGETS),$(eval $(call build_target,$(t))))
.PHONY: $(subst /,-,$(TARGETS))

##@ Cleanup

.PHONY: clean
clean: ## Remove build artifacts and coverage
	rm -f $(BINARY) cover.out
	rm -rf $(DIST)
