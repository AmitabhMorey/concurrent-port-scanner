package main

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Outputter handles different output formats
type Outputter struct {
	format   string
	filename string
}

// NewOutputter creates a new outputter
func NewOutputter(format, filename string) *Outputter {
	return &Outputter{
		format:   format,
		filename: filename,
	}
}

// Output writes results in the specified format
func (o *Outputter) Output(results []ScanResult, duration time.Duration) error {
	// Sort results by host and port
	sort.Slice(results, func(i, j int) bool {
		if results[i].Host != results[j].Host {
			return results[i].Host < results[j].Host
		}
		return results[i].Port < results[j].Port
	})
	
	switch o.format {
	case "json":
		return o.outputJSON(results, duration)
	case "csv":
		return o.outputCSV(results, duration)
	case "console":
		return o.outputConsole(results, duration)
	default:
		return fmt.Errorf("unsupported format: %s", o.format)
	}
}

// outputJSON outputs results in JSON format
func (o *Outputter) outputJSON(results []ScanResult, duration time.Duration) error {
	output := struct {
		Timestamp time.Time    `json:"timestamp"`
		Duration  string       `json:"duration"`
		Results   []ScanResult `json:"results"`
		Summary   ScanSummary  `json:"summary"`
	}{
		Timestamp: time.Now(),
		Duration:  duration.String(),
		Results:   results,
		Summary:   generateSummary(results),
	}
	
	jsonData, err := json.MarshalIndent(output, "", "  ")
	if err != nil {
		return err
	}
	
	if o.filename != "" {
		return os.WriteFile(o.filename, jsonData, 0644)
	}
	
	fmt.Println(string(jsonData))
	return nil
}

// outputCSV outputs results in CSV format
func (o *Outputter) outputCSV(results []ScanResult, duration time.Duration) error {
	var file *os.File
	var err error
	
	if o.filename != "" {
		file, err = os.Create(o.filename)
		if err != nil {
			return err
		}
		defer file.Close()
	} else {
		file = os.Stdout
	}
	
	writer := csv.NewWriter(file)
	defer writer.Flush()
	
	// Write header
	header := []string{"Host", "Port", "Status", "Service", "Banner", "Latency_ms", "Error"}
	if err := writer.Write(header); err != nil {
		return err
	}
	
	// Write results
	for _, result := range results {
		status := "closed"
		if result.Open {
			status = "open"
		}
		
		record := []string{
			result.Host,
			strconv.Itoa(result.Port),
			status,
			result.Service,
			result.Banner,
			fmt.Sprintf("%.2f", float64(result.Latency.Nanoseconds())/1000000),
			result.Error,
		}
		
		if err := writer.Write(record); err != nil {
			return err
		}
	}
	
	return nil
}

// outputConsole outputs results in a human-readable console format
func (o *Outputter) outputConsole(results []ScanResult, duration time.Duration) error {
	var output string
	
	if o.filename != "" {
		file, err := os.Create(o.filename)
		if err != nil {
			return err
		}
		defer file.Close()
		
		// Generate console output and write to file
		consoleOutput := o.generateConsoleOutput(results, duration)
		_, err = file.WriteString(consoleOutput)
		return err
	}
	
	// Output to console
	output = o.generateConsoleOutput(results, duration)
	fmt.Print(output)
	return nil
}

// generateConsoleOutput creates formatted console output
func (o *Outputter) generateConsoleOutput(results []ScanResult, duration time.Duration) string {
	var output string
	
	// Group results by host
	hostResults := make(map[string][]ScanResult)
	for _, result := range results {
		hostResults[result.Host] = append(hostResults[result.Host], result)
	}
	
	// Header
	output += "\n" + strings.Repeat("=", 80) + "\n"
	output += "               🔍 CONCURRENT NETWORK PORT SCANNER RESULTS\n"
	output += strings.Repeat("=", 80) + "\n\n"
	
	// Results for each host
	for host, hostRes := range hostResults {
		openPorts := 0
		for _, r := range hostRes {
			if r.Open {
				openPorts++
			}
		}
		
		output += fmt.Sprintf("🎯 Host: %s (%d open ports)\n", host, openPorts)
		output += strings.Repeat("-", 50) + "\n"
		
		if openPorts == 0 {
			output += "   No open ports found\n\n"
			continue
		}
		
		// Show only open ports in summary
		for _, result := range hostRes {
			if result.Open {
				latencyMs := float64(result.Latency.Nanoseconds()) / 1000000
				
				if result.Banner != "" {
					output += fmt.Sprintf("   ✅ %d/tcp    %-12s (%.1fms) - %s\n", 
						result.Port, result.Service, latencyMs, result.Banner)
				} else {
					output += fmt.Sprintf("   ✅ %d/tcp    %-12s (%.1fms)\n", 
						result.Port, result.Service, latencyMs)
				}
			}
		}
		output += "\n"
	}
	
	// Summary
	summary := generateSummary(results)
	output += strings.Repeat("=", 80) + "\n"
	output += "📊 SCAN SUMMARY\n"
	output += strings.Repeat("=", 80) + "\n"
	output += fmt.Sprintf("⏱️  Scan Duration: %v\n", duration)
	output += fmt.Sprintf("🎯 Hosts Scanned: %d\n", summary.HostsScanned)
	output += fmt.Sprintf("🔍 Ports Scanned: %d\n", summary.PortsScanned)
	output += fmt.Sprintf("✅ Open Ports: %d\n", summary.OpenPorts)
	output += fmt.Sprintf("❌ Closed Ports: %d\n", summary.ClosedPorts)
	output += fmt.Sprintf("📈 Success Rate: %.1f%%\n", summary.SuccessRate)
	
	if len(summary.TopServices) > 0 {
		output += "\n🔧 Detected Services:\n"
		for service, count := range summary.TopServices {
			output += fmt.Sprintf("   - %s: %d ports\n", service, count)
		}
	}
	
	output += "\n"
	return output
}

// ScanSummary contains summary statistics
type ScanSummary struct {
	HostsScanned  int            `json:"hosts_scanned"`
	PortsScanned  int            `json:"ports_scanned"`
	OpenPorts     int            `json:"open_ports"`
	ClosedPorts   int            `json:"closed_ports"`
	SuccessRate   float64        `json:"success_rate"`
	TopServices   map[string]int `json:"top_services"`
}

// generateSummary creates summary statistics from scan results
func generateSummary(results []ScanResult) ScanSummary {
	hosts := make(map[string]bool)
	services := make(map[string]int)
	openPorts := 0
	
	for _, result := range results {
		hosts[result.Host] = true
		if result.Open {
			openPorts++
			if result.Service != "" && result.Service != "unknown" {
				services[result.Service]++
			}
		}
	}
	
	successRate := 0.0
	if len(results) > 0 {
		successRate = (float64(openPorts) / float64(len(results))) * 100
	}
	
	return ScanSummary{
		HostsScanned: len(hosts),
		PortsScanned: len(results),
		OpenPorts:    openPorts,
		ClosedPorts:  len(results) - openPorts,
		SuccessRate:  successRate,
		TopServices:  services,
	}
}
