package cli

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/NsovoBaloyi/punch-bus/pkg/enumns"
	"github.com/fatih/color"
	"github.com/projectdiscovery/gologger"
	"github.com/rodaine/table"
	"github.com/spf13/cobra"
)

var enumCmd = &cobra.Command{
	Use:   "enum",
	Short: "Namespace enumeration and reconnaissance",
}

var enumNamespacesCmd = &cobra.Command{
	Use:     "namespaces",
	Aliases: []string{"ns"},
	Short:   "Enumerate valid Azure Service Bus namespaces from a wordlist",
	RunE: func(cmd *cobra.Command, args []string) error {
		// Placeholder for enumeration logic
		//gologger.Info().Msg("Starting namespace enumeration and reconnaissance...")

		wordlist, _ := cmd.Flags().GetString("wordlist")
		method, _ := cmd.Flags().GetString("method")
		threads, _ := cmd.Flags().GetInt("threads")
		timeout, _ := cmd.Flags().GetInt("timeout")
		prefix, _ := cmd.Flags().GetString("prefix")
		suffix, _ := cmd.Flags().GetString("suffix")
		output, _ := cmd.Flags().GetString("output")

		gologger.Info().Msgf("Starting enumeration using %s method...", method)

		onResult := func(res enumns.NSResult) {
			extra := ""
			if res.IP != "" {
				extra += fmt.Sprintf("  (%s)", res.IP)
			}
			if res.StatusCode != 0 {
				extra += fmt.Sprintf("  [HTTP %d]", res.StatusCode)
			}

			gologger.Info().Msgf("FOUND: %s%s", res.FQDN, extra)
		}

		foundNS, err := enumns.EnumerateNamespaces(
			cmd.Context(), wordlist, method, threads,
			time.Duration(timeout)*time.Second,
			prefix, suffix, output, onResult,
		)

		if err != nil {
			return err
		}

		gologger.Info().Msgf("Enumeration completed: %d valid namespaces found", len(foundNS))

		if len(foundNS) > 0 {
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
			fmt.Println()
		} else {
			color.Yellow("No valid namespaces found.\n")
		}

		if output != "" {
			color.Green("Results saved to %s", output)
		}

		return nil
	},
}

var mutateCmd = &cobra.Command{
	Use:     "mutate",
	Aliases: []string{"mt"},
	Short:   "Generate a mutated wordlist from base org/company names",
	RunE: func(cmd *cobra.Command, args []string) error {
		words, _ := cmd.Flags().GetString("words")
		output, _ := cmd.Flags().GetString("output")

		base := strings.Split(words, ",")
		for i := range base {
			base[i] = strings.TrimSpace(base[i])
		}

		mutations := enumns.GenerateMutations(base)

		if err := os.WriteFile(output, []byte(strings.Join(mutations, "\n")+"\n"), 0644); err != nil {
			//gologger.Fatal().Msgf("Error writing wordlist: %s", err)
			return fmt.Errorf("writing wordlist: %w", err)
		}

		color.Green("Generated %d mutations → %s", len(mutations), output)

		return nil
	},
}

func init() {
	rootCmd.AddCommand(enumCmd)
	enumCmd.AddCommand(enumNamespacesCmd, mutateCmd)

	enumNamespacesCmd.Flags().StringP("wordlist", "w", "", "Path to the wordlist file")
	enumNamespacesCmd.Flags().StringP("method", "m", "dns", "Probe method: dns or https (default: dns)")
	enumNamespacesCmd.Flags().IntP("threads", "t", 150, "Number of concurrent threads (default: 150)")
	enumNamespacesCmd.Flags().Int("timeout", 5, "HTTP timeout in seconds (default: 5)")
	enumNamespacesCmd.Flags().StringP("prefix", "p", "", "Prefix to prepend")
	enumNamespacesCmd.Flags().StringP("suffix", "s", "", "Suffix to append")
	enumNamespacesCmd.Flags().StringP("output", "o", "", "Save results to JSON")
	enumNamespacesCmd.MarkFlagRequired("wordlist")

	mutateCmd.Flags().StringP("words", "w", "", "Comma-separated base words")
	mutateCmd.Flags().StringP("output", "o", "", "Output wordlist file")
	mutateCmd.MarkFlagRequired("words")
	mutateCmd.MarkFlagRequired("output")
}
