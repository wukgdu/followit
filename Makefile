GO ?= go

.PHONY: build test race vet cover test-integration release goreleaser fmt

build:
	$(GO) build ./...

test:
	$(GO) test ./...

race:
	$(GO) test -race ./...

vet:
	$(GO) vet ./...

cover:
	$(GO) test -coverprofile=coverage.out ./...
	$(GO) tool cover -func=coverage.out | tail -1

test-integration:
	./scripts/integration.sh

VERSION ?=
release:
	./scripts/release.sh $(VERSION)

GORELEASER ?= goreleaser
GORELEASER_FLAGS ?=
goreleaser:
	@command -v "$(GORELEASER)" >/dev/null 2>&1 || { \
		echo "goreleaser not found; install it from https://goreleaser.com/install/ (or set GORELEASER=path)" >&2; \
		exit 1; \
	}
	"$(GORELEASER)" release --clean $(GORELEASER_FLAGS)

fmt:
	gofmt -w .
