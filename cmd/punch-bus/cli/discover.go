package cli

import (
	"github.com/projectdiscovery/gologger"
	"github.com/spf13/cobra"
)

var discoverCmd = &cobra.Command{
	Use:   "discover",
	Short: "Enumerate and discover Azure Service Bus resources",
}

var discoverAllCmd = &cobra.Command{
	Use:   "all",
	Short: "Full enumeration of the namespace",
	RunE: func(cmd *cobra.Command, args []string) error {
		// Placeholder for discovery logic
		gologger.Info().Msg("Starting discovery of Azure Service Bus resources...")
		return nil
	},
}

var discoverQueuesCmd = &cobra.Command{
	Use:   "queues",
	Short: "Enumerate all queues",
	RunE: func(cmd *cobra.Command, args []string) error {
		// Placeholder for discovery logic
		gologger.Info().Msg("Starting discovery of Azure Service Bus resources...")
		return nil
	},
}

var discoverTopicsCmd = &cobra.Command{
	Use:   "topics",
	Short: "Enumerate all topics",
	RunE: func(cmd *cobra.Command, args []string) error {
		// Placeholder for discovery logic
		gologger.Info().Msg("Starting discovery of Azure Service Bus resources...")
		return nil
	},
}

func init() {
	rootCmd.AddCommand(discoverCmd)
	discoverCmd.AddCommand(discoverAllCmd, discoverQueuesCmd, discoverTopicsCmd)

	for _, c := range []*cobra.Command{discoverAllCmd, discoverQueuesCmd, discoverTopicsCmd} {
		c.Flags().StringP("output", "o", "", " Export result in JSON file")
	}

}
