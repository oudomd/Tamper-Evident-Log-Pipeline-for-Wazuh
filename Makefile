.PHONY: build test test-race vet fmt lint smoke run-receiver run-agent run-verifier clean

BIN_DIR := dist
AGENT_BIN := $(BIN_DIR)/agent
VERIFIER_BIN := $(BIN_DIR)/verifier
RECEIVER_BIN := $(BIN_DIR)/receiver

build: $(AGENT_BIN) $(VERIFIER_BIN) $(RECEIVER_BIN)

$(AGENT_BIN):
	@mkdir -p $(BIN_DIR)
	go build -o $(AGENT_BIN) ./cmd/agent

$(VERIFIER_BIN):
	@mkdir -p $(BIN_DIR)
	go build -o $(VERIFIER_BIN) ./cmd/verifier

$(RECEIVER_BIN):
	@mkdir -p $(BIN_DIR)
	go build -o $(RECEIVER_BIN) ./cmd/receiver

test:
	go test ./...

test-race:
	go test -race ./...

vet:
	go vet ./...

fmt:
	go fmt ./...

lint: vet

smoke: build
	bash scripts/smoke-test.sh

run-receiver: $(RECEIVER_BIN)
	./$(RECEIVER_BIN)

run-agent: $(AGENT_BIN)
	./$(AGENT_BIN)

run-verifier: $(VERIFIER_BIN)
	./$(VERIFIER_BIN)

clean:
	rm -rf $(BIN_DIR)
