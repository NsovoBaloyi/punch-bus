package enumns

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fatih/color"
	"github.com/projectdiscovery/gologger"
	"github.com/rodaine/table"
)

const sbSuffix = ".servicebus.windows.net"

type NSReponse struct {
	Namespace  string `json:"namespace"`
	FQDN       string `json:"fqdn"`
	Exists     bool   `json:"exists"`
	IP         string `json:"ip,omitempty"`
	StatusCode int    `json:"status_code,omitempty"`
	Method     string `json:"method"`
}

func checkDNS(namespace string) NSReponse {
	fqdn := namespace + sbSuffix
	result := NSReponse{
		Namespace: namespace,
		FQDN:      fqdn,
		Method:    "dns",
	}

	ips, err := net.LookupHost(fqdn)
	if err == nil && len(ips) > 0 {
		result.Exists = true
		result.IP = ips[0]
	}

	return result
}

func checkHTTPS(namespace string, timeout time.Duration) NSReponse {
	fqdn := namespace + sbSuffix
	res := NSReponse{
		Namespace: namespace,
		FQDN:      fqdn,
		Method:    "https",
	}

	client := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	gologger.Verbose().Msgf("Testing namespace: %s", fqdn)
	resp, err := client.Get("https://" + fqdn + "/")
	if err == nil {
		res.Exists = true
		res.StatusCode = resp.StatusCode
		resp.Body.Close()
		ips, err := net.LookupHost(fqdn)
		if err == nil && len(ips) > 0 {
			res.IP = ips[0]
		}
	} else {
		ips, err := net.LookupHost(fqdn)
		if err == nil && len(ips) > 0 {
			res.Exists = true
			res.IP = ips[0]
		}

	}
	return res
}

func EnumerateNamespaces(wordlist string, method string, threads int, timeout time.Duration, prefix string, suffix string, output string) ([]NSReponse, error) {
	// Placeholder for enumeration logic
	// This function would contain the actual implementation for enumerating Azure Service Bus namespaces

	file, err := os.Open(wordlist)

	if err != nil {
		gologger.Fatal().Msgf("Error opening wordlist: %s", err)
	}
	defer file.Close()

	var words []string

	// Read the wordlist file and populate the words slice
	// This is a placeholder for reading the file, you would need to implement the actual reading logic

	scanner := bufio.NewScanner(file)

	for scanner.Scan() {

		line := strings.TrimSpace(scanner.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			words = append(words, line)
		}
	}

	// Apply prefix and suffix to each word and construct the full namespace

	if prefix != "" || suffix != "" {
		var modifiedWords []string

		for _, word := range words {
			modifiedWords = append(modifiedWords, prefix+word+suffix)
			if prefix != "" {
				modifiedWords = append(modifiedWords, word+"-"+strings.TrimRight(prefix, "-"))
			}
			if suffix != "" {
				modifiedWords = append(modifiedWords, strings.TrimLeft(suffix, "-")+"-"+word)
			}
		}

		words = modifiedWords
	}

	total := len(words)

	gologger.Info().Msgf("Starting enumeration of %d namespaces using %s method", total, method)
	/*bar := progressbar.NewOptions(total,
		progressbar.OptionSetDescription("Probing..."),
		progressbar.OptionShowCount(),
		progressbar.OptionSetWidth(40),
		progressbar.OptionClearOnFinish(),
	)*/
	var (
		foundNS []NSReponse
		mu      sync.Mutex
		counter int64
	)

	sem := make(chan struct{}, threads)
	var wg sync.WaitGroup

	for _, word := range words {
		wg.Add(1)
		sem <- struct{}{}

		go func(w string) {
			defer wg.Done()
			defer func() { <-sem }()

			var res NSReponse

			if method == "https" {
				res = checkHTTPS(w, timeout)
			} else {
				res = checkDNS(w)
			}

			atomic.AddInt64(&counter, 1)
			//bar.Add(1)

			if res.Exists {
				mu.Lock()
				foundNS = append(foundNS, res)
				mu.Unlock()

				extra := ""
				if res.IP != "" {
					extra += fmt.Sprintf("  (%s)", res.IP)
				}
				if res.StatusCode != 0 {
					extra += fmt.Sprintf("  [HTTP %d]", res.StatusCode)
				}

				gologger.Verbose().Msgf("FOUND: %s%s", res.FQDN, extra)

			}
		}(word)
	}

	wg.Wait()

	//bar.Finish()

	//Print results
	gologger.Info().Msgf("Enumeration completed: %d valid namespaces found out of %d tested", len(foundNS), total)

	if len(foundNS) > 0 {
		sort.Slice(foundNS, func(i, j int) bool { return foundNS[i].Namespace < foundNS[j].Namespace })

		headerFmt := color.New(color.FgCyan, color.Bold).SprintfFunc()
		cols := []interface{}{"Namespace", "FQDN", "IP"}
		if method == "https" {
			cols = append(cols, "HTTP Status")
		}
		tbl := table.New(cols...)
		tbl.WithHeaderFormatter(headerFmt)

		for _, r := range foundNS {
			ip := r.IP
			if ip == "" {
				ip = "N/A"
			}
			row := []interface{}{r.Namespace, r.FQDN, ip}
			if method == "https" {
				sc := "N/A"
				if r.StatusCode != 0 {
					sc = fmt.Sprintf("%d", r.StatusCode)
				}
				row = append(row, sc)
			}
			tbl.AddRow(row...)
		}
		color.New(color.FgWhite, color.Bold).Printf("\n═══ Valid Service Bus Namespaces (%d found) ═══\n", len(foundNS))
		tbl.Print()
	} else {
		color.Yellow("No valid namespaces found.")
	}
	fmt.Println()

	return foundNS, nil
}

func GenerateMutations(base []string) []string {
	suffixes := []string{
		"", "-sb", "-servicebus", "-bus", "-messaging",
		"-prod", "-dev", "uat", "nonprod", "-staging", "-stage", "-uat", "-test", "-qa",
		"-events", "-notifications", "-commands", "-integration",
		"-east", "-west", "-eu", "-us", "-apac",
		"-001", "-002", "-01", "-02", "-1", "-2",
	}

	prefixes := []string{"", "sb-", "bus-", "asb-"}

	var mutations []string
	seen := make(map[string]bool)

	for _, word := range base {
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
