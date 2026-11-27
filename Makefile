.PHONY: all build run test bench clean docker-build cli-audit cli-sentry cli-bench

# Go parameters
GOCMD=go
GOBUILD=$(GOCMD) build
GOTEST=$(GOCMD) test
GOCLEAN=$(GOCMD) clean
BINARY_NAME=bin/zerotrust-vault
CLI_BINARY_NAME=bin/zerotrust-vault-cli

all: test build

build:
	@mkdir -p bin
	@echo "==> Building ZeroTrust-Vault server..."
	$(GOBUILD) -o $(BINARY_NAME) cmd/server/main.go
	@echo "==> Building ZeroTrust-Vault CLI..."
	$(GOBUILD) -o $(CLI_BINARY_NAME) cmd/cli/main.go
	@echo "==> Build complete: $(BINARY_NAME) and $(CLI_BINARY_NAME)"

run: build
	@echo "==> Starting ZeroTrust-Vault Server on http://localhost:8080..."
	./$(BINARY_NAME) --port=8080

test:
	@echo "==> Running full test suite..."
	$(GOTEST) -v ./...

bench:
	@echo "==> Running scientific benchmark suite..."
	$(GOTEST) -bench=. -benchmem ./test/...

cli-audit: build
	@echo "==> Running CLI audit verification..."
	./$(CLI_BINARY_NAME) audit --blocks=100

cli-tamper: build
	@echo "==> Simulating malicious tampering detection..."
	./$(CLI_BINARY_NAME) audit --blocks=100 --tamper

cli-sentry: build
	@echo "==> Evaluating payload corruption entropy detection..."
	./$(CLI_BINARY_NAME) sentry-check --corrupt

cli-bench: build
	@echo "==> Running CLI benchmark suite across 10,000 records..."
	./$(CLI_BINARY_NAME) benchmark --records=10000

clean:
	@echo "==> Cleaning build artifacts..."
	$(GOCLEAN)
	rm -rf bin/

docker-build:
	@echo "==> Building Docker image..."
	docker build -t zerotrust-vault:latest .
