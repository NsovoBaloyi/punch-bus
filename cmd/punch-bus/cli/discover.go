package cli

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/NsovoBaloyi/punch-bus/pkg/discovery"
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

		gologger.Info().Msg("Starting discovery of Azure Service Bus resources...")
		c, err := requireConn()
		if err != nil {
			return err
		}
		defer c.Close()

		queues, err := discovery.EnumerateQueues(c)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Queue enumeration failed: %v\n", err)
		} else {
			discovery.PrintQueueTable(queues)
		}

		topics, err := discovery.EnumerateTopics(c)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Topic enumeration failed: %v\n", err)
		} else {
			discovery.PrintTopicTable(topics)
		}

		output, _ := cmd.Flags().GetString("output")
		if output != "" {
			result := map[string]interface{}{"queues": queues, "topics": topics}
			data, _ := json.MarshalIndent(result, "", "  ")
			return os.WriteFile(output, data, 0644)
		}
		return nil
	},
}

var discoverQueuesCmd = &cobra.Command{
	Use:   "queues",
	Short: "Enumerate all queues",
	RunE: func(cmd *cobra.Command, args []string) error {
		gologger.Info().Msg("Starting discovery of Azure Service Bus resources...")
		c, err := requireConn()
		if err != nil {
			return err
		}
		defer c.Close()

		queues, err := discovery.EnumerateQueues(c)
		if err != nil {
			return err
		}
		discovery.PrintQueueTable(queues)

		output, _ := cmd.Flags().GetString("output")
		if output != "" {
			data, _ := json.MarshalIndent(queues, "", "  ")
			return os.WriteFile(output, data, 0644)
		}
		return nil
	},
}

var discoverTopicsCmd = &cobra.Command{
	Use:   "topics",
	Short: "Enumerate all topics",
	RunE: func(cmd *cobra.Command, args []string) error {
		gologger.Info().Msg("Starting discovery of Azure Service Bus resources...")

		c, err := requireConn()
		if err != nil {
			return err
		}
		defer c.Close()

		topics, err := discovery.EnumerateTopics(c)
		if err != nil {
			return err
		}
		discovery.PrintTopicTable(topics)

		output, _ := cmd.Flags().GetString("output")
		if output != "" {
			data, _ := json.MarshalIndent(topics, "", "  ")
			return os.WriteFile(output, data, 0644)
		}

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
