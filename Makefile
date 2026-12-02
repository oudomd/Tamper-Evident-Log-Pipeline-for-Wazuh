.PHONY: build test lint run-agent run-verifier clean

BIN_DIR := dist
AGENT_BIN := $(BIN_DIR)/agent
VERIFIER_BIN := $(BIN_DIR)/verifier

build: $(AGENT_BIN) $(VERIFIER_BIN)

$(AGENT_BIN):
	@mkdir -p $(BIN_DIR)
	go build -o $(AGENT_BIN) ./cmd/agent

$(VERIFIER_BIN):
	@mkdir -p $(BIN_DIR)
	go build -o $(VERIFIER_BIN) ./cmd/verifier

test:
	go test ./...

lint:
	golangci-lint run

run-agent: $(AGENT_BIN)
	./$(AGENT_BIN)

run-verifier: $(VERIFIER_BIN)
	./$(VERIFIER_BIN)

clean:
	rm -rf $(BIN_DIR)
