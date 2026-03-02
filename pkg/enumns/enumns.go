package enumns

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/projectdiscovery/gologger"
)

const sbSuffix = ".servicebus.windows.net"

// NSResult holds the result of a namespace probe.
type NSResult struct {
	Namespace  string `json:"namespace"`
	FQDN       string `json:"fqdn"`
	Exists     bool   `json:"exists"`
	IP         string `json:"ip,omitempty"`
	StatusCode int    `json:"status_code,omitempty"`
	Method     string `json:"method"`
}

func checkDNS(ctx context.Context, namespace string) NSResult {
	fqdn := namespace + sbSuffix
	result := NSResult{
		Namespace: namespace,
		FQDN:      fqdn,
		Method:    "dns",
	}

	// We can't cancel the default net.LookupHost trivially before Go 1.20 Resolver.LookupNetIP,
	// but we can at least respect ctx.Done() if checking early.
	if err := ctx.Err(); err != nil {
		return result
	}

	gologger.Verbose().Msgf("Probing DNS: %s", fqdn)
	ips, err := net.LookupHost(fqdn)
	if err == nil && len(ips) > 0 {
		result.Exists = true
		result.IP = ips[0]
	}
	return result
}

func checkHTTPS(ctx context.Context, namespace string, timeout time.Duration, client *http.Client) NSResult {
	fqdn := namespace

	if !strings.Contains(fqdn, sbSuffix) {
		fqdn = namespace + sbSuffix
	}

	res := NSResult{
		Namespace: namespace,
		FQDN:      fqdn,
		Method:    "https",
	}

	if err := ctx.Err(); err != nil {
		return res
	}

	req, err := http.NewRequestWithContext(ctx, "GET", "https://"+fqdn+"/", nil)
	if err != nil {
		return res
	}

	gologger.Verbose().Msgf("Probing HTTPS: %s", fqdn)
	resp, err := client.Do(req)

	ips, dnsErr := net.LookupHost(fqdn)
	var ip string
	if dnsErr == nil && len(ips) > 0 {
		ip = ips[0]
	}

	if err == nil {
		res.Exists = true
		res.StatusCode = resp.StatusCode
		resp.Body.Close()
		if ip != "" {
			res.IP = ip
		}
	} else if ip != "" {
		// Even if HTTP fails (timeout, cert error, etc), if DNS resolved, the namespace exists
		res.Exists = true
		res.IP = ip
	}

	return res
}

func EnumerateNamespaces(ctx context.Context, wordlist string, method string, threads int, timeout time.Duration, prefix string, suffix string, output string, onResult func(res NSResult)) ([]NSResult, error) {
	file, err := os.Open(wordlist)

	if err != nil {
		return nil, fmt.Errorf("opening wordlist: %w", err)
	}
	defer file.Close()

	var words []string

	scanner := bufio.NewScanner(file)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			words = append(words, line)
		}
	}

	if prefix != "" || suffix != "" {
		var modifiedWords []string

		seen := make(map[string]bool)
		addUnique := func(s string) {
			if !seen[s] {
				seen[s] = true
				modifiedWords = append(modifiedWords, s)
			}
		}
		for _, word := range words {
			addUnique(prefix + word + suffix)
			if prefix != "" {
				addUnique(word + "-" + strings.TrimRight(prefix, "-"))
			}
			if suffix != "" {
				addUnique(strings.TrimLeft(suffix, "-") + "-" + word)
			}
		}
		words = modifiedWords
	}

	var (
		foundNS []NSResult
		mu      sync.Mutex
	)

	// Single optimized HTTP client that properly handles hundreds of connections
	// and doesn't exhaust local ephemeral ports by re-negotiating constantly.
	sharedClient := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			MaxIdleConns:        100,
			MaxIdleConnsPerHost: 10,
			IdleConnTimeout:     30 * time.Second,
			DisableKeepAlives:   false,
		},
	}

	sem := make(chan struct{}, threads)
	var wg sync.WaitGroup

	for _, word := range words {
		// Stop queueing new tasks if context is cancelled
		if err := ctx.Err(); err != nil {
			break
		}

		wg.Add(1)
		sem <- struct{}{}

		go func(w string) {
			defer wg.Done()
			defer func() { <-sem }()

			var res NSResult

			if method == "https" {
				res = checkHTTPS(ctx, w, timeout, sharedClient)
			} else {
				res = checkDNS(ctx, w)
			}

			if res.Exists {
				mu.Lock()
				foundNS = append(foundNS, res)
				mu.Unlock()

				if onResult != nil {
					onResult(res)
				}
			}
		}(word)
	}

	wg.Wait()

	// Save results
	if output != "" {
		data, _ := json.MarshalIndent(foundNS, "", "  ")
		if err := os.WriteFile(output, data, 0644); err != nil {
			return foundNS, fmt.Errorf("saving results: %w", err)
		}
	}

	return foundNS, nil
}

func GenerateMutations(baseWords []string) []string {
	suffixes := []string{
		"", "-sb", "-servicebus", "-bus", "-messaging",
		"-prod", "-dev", "-uat", "-nonprod", "-staging", "-stage", "-test", "-qa",
		"-events", "-notifications", "-commands", "-integration",
		"-east", "-west", "-eu", "-us", "-apac",
		"-001", "-002", "-01", "-02", "-1", "-2",
	}

	prefixes := []string{"", "sb-", "bus-", "asb-"}

	var mutations []string
	seen := make(map[string]bool)

	for _, word := range baseWords {
		for _, s := range suffixes {
			candidate := word + s

			if !seen[candidate] {
				seen[candidate] = true
				mutations = append(mutations, candidate)
			}
		}

		for _, p := range prefixes {
			if p == "" {
				continue
			}

			candidate := p + word
			if !seen[candidate] {
				seen[candidate] = true
				mutations = append(mutations, candidate)
			}
		}
	}

	sort.Strings(mutations)
	return mutations
}
