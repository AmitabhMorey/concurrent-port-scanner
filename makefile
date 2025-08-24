# Concurrent Network Port Scanner Makefile

# Binary name  
BINARY_NAME=port-scanner

# Build directory
BUILD_DIR=build

# Go parameters
GOCMD=go
GOBUILD=$(GOCMD) build
GOCLEAN=$(GOCMD) clean
GOTEST=$(GOCMD) test
GOGET=$(GOCMD) get
GOMOD=$(GOCMD) mod

# Build the application
build:
	@echo "🔨 Building $(BINARY_NAME)..."
	@mkdir -p $(BUILD_DIR)
	$(GOBUILD) -o $(BUILD_DIR)/$(BINARY_NAME) -v ./...
	@echo "✅ Build complete: $(BUILD_DIR)/$(BINARY_NAME)"

# Run with test parameters
run:
	$(GOCMD) run . -target scanme.nmap.org -ports 22,80,443 -verbose

# Test with JSON output
test-json:
	$(GOCMD) run . -target scanme.nmap.org -format json -output test-results.json

# Clean build artifacts
clean:
	@echo "🧹 Cleaning build artifacts..."
	$(GOCLEAN)
	rm -rf $(BUILD_DIR)
	rm -f test-results.*

# Format code
fmt:
	@echo "🎨 Formatting code..."
	$(GOCMD) fmt ./...

# Show help
help:
	@echo "🔍 Concurrent Network Port Scanner - Available Commands:"
	@echo ""
	@echo "  build        - Build the application"
	@echo "  run          - Run with test parameters"
	@echo "  test-json    - Test with JSON output"
	@echo "  clean        - Clean build artifacts"
	@echo "  fmt          - Format code"
	@echo "  help         - Show this help message"

.PHONY: build run test-json clean fmt help
