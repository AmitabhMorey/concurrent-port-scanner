#!/bin/bash

# Example usage script for the Concurrent Network Port Scanner
echo "🔍 Concurrent Network Port Scanner - Example Usage"
echo "================================================"

# Check if Go is installed
if ! command -v go &> /dev/null; then
    echo "❌ Go is not installed. Please install Go 1.21+ first."
    exit 1
fi

echo "✅ Go found: $(go version)"
echo ""

# Basic scan example
echo "📡 Example 1: Basic scan of scanme.nmap.org"
echo "Command: go run . -target scanme.nmap.org -ports 22,80,443"
echo ""
go run . -target scanme.nmap.org -ports 22,80,443
echo ""

echo "🎉 Example completed!"
echo "🚀 Ready for the BreachForce meetup!"
