GO ?= go

.PHONY: build test race vet cover test-integration release fmt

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

fmt:
	gofmt -w .
