package main

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ScanResult represents the result of scanning a single port
type ScanResult struct {
	Host    string        `json:"host"`
	Port    int           `json:"port"`
	Open    bool          `json:"open"`
	Service string        `json:"service,omitempty"`
	Banner  string        `json:"banner,omitempty"`
	Error   string        `json:"error,omitempty"`
	Latency time.Duration `json:"latency"`
}

// ScanConfig holds all scanning configuration
type ScanConfig struct {
	Target     string
	Ports      string
	Threads    int
	Timeout    time.Duration
	Verbose    bool
	UDP        bool
	Services   bool
	OutputFile string
	Format     string
}

// Scanner handles the port scanning operations
type Scanner struct {
	config  *ScanConfig
	targets []string
	ports   []int
}

// NewScanner creates a new scanner instance
func NewScanner(config *ScanConfig) *Scanner {
	scanner := &Scanner{
		config: config,
	}
	
	// Parse targets (handle CIDR notation)
	scanner.targets = scanner.parseTargets(config.Target)
	
	// Parse ports
	var err error
	scanner.ports, err = scanner.parsePorts(config.Ports)
	if err != nil {
		panic(fmt.Sprintf("Error parsing ports: %v", err))
	}
	
	return scanner
}

// parseTargets handles IP addresses, hostnames, and CIDR ranges
func (s *Scanner) parseTargets(target string) []string {
	var targets []string
	
	// Check if it's a CIDR range
	if strings.Contains(target, "/") {
		_, ipnet, err := net.ParseCIDR(target)
		if err != nil {
			// Not a valid CIDR, treat as single target
			return []string{target}
		}
		
		// Generate all IPs in the CIDR range
		for ip := ipnet.IP.Mask(ipnet.Mask); ipnet.Contains(ip); inc(ip) {
			targets = append(targets, ip.String())
		}
		
		// Remove network and broadcast addresses for /24 and smaller
		if len(targets) > 2 {
			targets = targets[1 : len(targets)-1]
		}
	} else {
		targets = []string{target}
	}
	
	return targets
}

// inc increments an IP address
func inc(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}

// parsePorts converts port string to slice of integers
func (s *Scanner) parsePorts(portStr string) ([]int, error) {
	var ports []int
	
	parts := strings.Split(portStr, ",")
	for _, part := range parts {
		part = strings.TrimSpace(part)
		
		if strings.Contains(part, "-") {
			// Handle range like "1-1024"
			rangeParts := strings.Split(part, "-")
			if len(rangeParts) != 2 {
				return nil, fmt.Errorf("invalid port range: %s", part)
			}
			
			start, err := strconv.Atoi(strings.TrimSpace(rangeParts[0]))
			if err != nil {
				return nil, fmt.Errorf("invalid start port: %s", rangeParts[0])
			}
			
			end, err := strconv.Atoi(strings.TrimSpace(rangeParts[1]))
			if err != nil {
				return nil, fmt.Errorf("invalid end port: %s", rangeParts[1])
			}
			
			for i := start; i <= end; i++ {
				ports = append(ports, i)
			}
		} else {
			// Handle single port
			port, err := strconv.Atoi(part)
			if err != nil {
				return nil, fmt.Errorf("invalid port: %s", part)
			}
			ports = append(ports, port)
		}
	}
	
	return ports, nil
}

// Scan performs the actual port scanning
func (s *Scanner) Scan() []ScanResult {
	var results []ScanResult
	var mutex sync.Mutex
	var wg sync.WaitGroup
	
	// Create semaphore to limit concurrent connections
	semaphore := make(chan struct{}, s.config.Threads)
	
	// Create jobs channel
	jobs := make(chan ScanJob, len(s.targets)*len(s.ports))
	
	// Generate all scan jobs
	for _, target := range s.targets {
		for _, port := range s.ports {
			jobs <- ScanJob{Host: target, Port: port}
		}
	}
	close(jobs)
	
	// Worker goroutines
	for i := 0; i < s.config.Threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobs {
				semaphore <- struct{}{} // Acquire semaphore
				
				result := s.scanPort(job.Host, job.Port)
				
				mutex.Lock()
				results = append(results, result)
				mutex.Unlock()
				
				if s.config.Verbose {
					status := "closed"
					if result.Open {
						status = "open"
					}
					fmt.Printf("%-15s:%-5d [%s] %s\n", 
						result.Host, result.Port, status, result.Service)
				}
				
				<-semaphore // Release semaphore
			}
		}()
	}
	
	wg.Wait()
	return results
}

// ScanJob represents a single scan task
type ScanJob struct {
	Host string
	Port int
}

// scanPort scans a single port on a host
func (s *Scanner) scanPort(host string, port int) ScanResult {
	start := time.Now()
	result := ScanResult{
		Host: host,
		Port: port,
		Open: false,
	}
	
	protocol := "tcp"
	if s.config.UDP {
		protocol = "udp"
	}
	
	// Attempt connection
	address := fmt.Sprintf("%s:%d", host, port)
	conn, err := net.DialTimeout(protocol, address, s.config.Timeout)
	result.Latency = time.Since(start)
	
	if err != nil {
		result.Error = err.Error()
		return result
	}
	
	result.Open = true
	defer conn.Close()
	
	// Service detection
	if s.config.Services && protocol == "tcp" {
		result.Service = s.detectService(port)
		
		// Banner grabbing for certain services
		if shouldGrabBanner(port) {
			banner := s.grabBanner(conn)
			if banner != "" {
				result.Banner = banner
			}
		}
	}
	
	return result
}

// detectService attempts to identify the service running on a port
func (s *Scanner) detectService(port int) string {
	services := map[int]string{
		21:    "ftp",
		22:    "ssh",
		23:    "telnet",
		25:    "smtp",
		53:    "dns",
		80:    "http",
		110:   "pop3",
		143:   "imap",
		443:   "https",
		993:   "imaps",
		995:   "pop3s",
		1433:  "mssql",
		3306:  "mysql",
		5432:  "postgresql",
		6379:  "redis",
		27017: "mongodb",
	}
	
	if service, exists := services[port]; exists {
		return service
	}
	
	return "unknown"
}

// shouldGrabBanner determines if we should attempt banner grabbing
func shouldGrabBanner(port int) bool {
	bannerPorts := map[int]bool{
		21:  true, // FTP
		22:  true, // SSH
		25:  true, // SMTP
		80:  true, // HTTP
		110: true, // POP3
		143: true, // IMAP
		443: false, // HTTPS (encrypted)
	}
	
	return bannerPorts[port]
}

// grabBanner attempts to grab a service banner
func (s *Scanner) grabBanner(conn net.Conn) string {
	// Set a shorter timeout for banner grabbing
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	
	buffer := make([]byte, 1024)
	n, err := conn.Read(buffer)
	if err != nil {
		return ""
	}
	
	banner := string(buffer[:n])
	// Clean up the banner (remove newlines, etc.)
	banner = strings.TrimSpace(banner)
	if len(banner) > 100 {
		banner = banner[:100] + "..."
	}
	
	return banner
}
