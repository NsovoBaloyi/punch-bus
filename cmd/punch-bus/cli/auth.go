package cli

import (
	"context"

	"github.com/NsovoBaloyi/punch-bus/pkg/auth"
	conn "github.com/NsovoBaloyi/punch-bus/pkg/connection"
	"github.com/projectdiscovery/gologger"
	"github.com/spf13/cobra"
)

var authCmd = &cobra.Command{
	Use:   "auth",
	Short: "Authentication and authorization testing",
}

var testPermsCmd = &cobra.Command{
	Use:   "test-perms",
	Short: "Test permissions of a Service Bus namespace using provided credentials",
	RunE: func(cmd *cobra.Command, args []string) error {

		gologger.Info().Msg("HERE 1")
		c := conn.New(conn.Config{
			Namespace:    "",
			ConnString:   "",
			TenantID:     "",
			ClientID:     "",
			ClientSecret: "",
			SASKeyName:   "",
			SASKey:       "",
			DefaultCred:  false,
		})
		gologger.Info().Msg("HERE 2")
		defer c.Close()
		gologger.Info().Msg("HERE 3")

		namespace, _ := cmd.Flags().GetString("namespace")
		queue, _ := cmd.Flags().GetString("queue")
		topic, _ := cmd.Flags().GetString("topic")

		entity := queue
		entityType := "queue"
		if entity == "" {
			entity = topic
			entityType = "topic"
		}
		if entity == "" {
			gologger.Fatal().Msg("specify --queue or --topic")
		}

		gologger.Info().Msg("HERE 4")
		auth.TestPermissions(context.Background(), c, namespace, entity, entityType)

		gologger.Info().Msg("HERE 5")
		return nil
	},
}

func init() {
	rootCmd.AddCommand(authCmd)
	authCmd.AddCommand(testPermsCmd)

	testPermsCmd.Flags().String("namespace", "", "Service Bus namespace")
	testPermsCmd.MarkFlagRequired("namespace")
	testPermsCmd.Flags().StringP("queue", "q", "", "Queue name to test permissions on")
	testPermsCmd.Flags().StringP("topic", "t", "", "Topic name to test permissions on")
}
