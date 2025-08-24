package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"time"
)

func main() {
	// Command line flags
	var (
		target     = flag.String("target", "", "Target IP address or hostname (required)")
		ports      = flag.String("ports", "1-1024", "Port range (e.g., 22,80,443 or 1-1000)")
		threads    = flag.Int("threads", 100, "Number of concurrent threads")
		timeout    = flag.Duration("timeout", 3*time.Second, "Connection timeout")
		outputFile = flag.String("output", "", "Output file (optional)")
		format     = flag.String("format", "console", "Output format: console, json, csv")
		verbose    = flag.Bool("verbose", false, "Verbose output")
		udp        = flag.Bool("udp", false, "Scan UDP ports (default is TCP)")
		services   = flag.Bool("services", true, "Detect services on open ports")
	)
	
	flag.Parse()
	
	// Validate required arguments
	if *target == "" {
		fmt.Println("Usage: go run . -target <IP/hostname> [options]")
		fmt.Println("\nExamples:")
		fmt.Println("  go run . -target 192.168.1.1")
		fmt.Println("  go run . -target scanme.nmap.org -ports 22,80,443")
		fmt.Println("  go run . -target 10.0.0.0/24 -threads 200 -format json")
		flag.PrintDefaults()
		os.Exit(1)
	}
	
	// Create scanner configuration
	config := &ScanConfig{
		Target:      *target,
		Ports:       *ports,
		Threads:     *threads,
		Timeout:     *timeout,
		Verbose:     *verbose,
		UDP:         *udp,
		Services:    *services,
		OutputFile:  *outputFile,
		Format:      *format,
	}
	
	// Initialize and run scanner
	scanner := NewScanner(config)
	
	fmt.Printf("🔍 Starting %s port scan on %s\n", 
		map[bool]string{true: "UDP", false: "TCP"}[*udp], *target)
	fmt.Printf("⚡ Using %d concurrent threads\n", *threads)
	fmt.Printf("⏱️  Connection timeout: %v\n\n", *timeout)
	
	start := time.Now()
	results := scanner.Scan()
	duration := time.Since(start)
	
	// Output results
	outputter := NewOutputter(*format, *outputFile)
	err := outputter.Output(results, duration)
	if err != nil {
		log.Fatalf("Error outputting results: %v", err)
	}
	
	// Summary
	openPorts := 0
	for _, result := range results {
		if result.Open {
			openPorts++
		}
	}
	
	fmt.Printf("\n📊 Scan completed in %v\n", duration)
	fmt.Printf("📈 Found %d open ports out of %d scanned\n", openPorts, len(results))
}
