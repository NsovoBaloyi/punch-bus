package cli

import (
	"github.com/NsovoBaloyi/punch-bus/pkg/auth"
	"github.com/spf13/cobra"
)

var authCmd = &cobra.Command{
	Use:   "auth",
	Short: "Authentication and authorization testing",
}

var testPermsCmd = &cobra.Command{
	Use:   "test-perms",
	Short: "Test permissions on a specific entity",
	Long:  "Test permissions of a Service Bus namespace using provided credentials",
	RunE: func(cmd *cobra.Command, args []string) error {

		c, err := requireConn()
		if err != nil {
			return err
		}
		defer c.Close()

		queue, _ := cmd.Flags().GetString("queue")
		topic, _ := cmd.Flags().GetString("topic")

		entity, entityType, err := resolveEntity(queue, topic)
		if err != nil {
			return err
		}

		auth.TestPermissions(c, entity, entityType)

		return nil

	},
}

var enumSASCmd = &cobra.Command{
	Use:   "enum-sas",
	Short: "Enumerate SAS policies across all entities",
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := requireConn()
		if err != nil {
			return err
		}
		defer c.Close()
		auth.EnumerateSASPolicies(c)
		return nil
	},
}

var genTokenCmd = &cobra.Command{
	Use:   "gen-token",
	Short: "Generate a SAS token for an entity",
	RunE: func(cmd *cobra.Command, args []string) error {
		entity, _ := cmd.Flags().GetString("entity")
		keyName, _ := cmd.Flags().GetString("key-name")
		key, _ := cmd.Flags().GetString("key")
		hours, _ := cmd.Flags().GetInt("hours")
		auth.GenerateSASToken(namespace, entity, keyName, key, hours)
		return nil
	},
}

func init() {
	rootCmd.AddCommand(authCmd)
	authCmd.AddCommand(testPermsCmd, enumSASCmd, genTokenCmd)

	testPermsCmd.Flags().StringP("queue", "q", "", "Queue to test")
	testPermsCmd.Flags().StringP("topic", "t", "", "Topic to test")

	genTokenCmd.Flags().StringP("entity", "e", "", "Entity path")
	genTokenCmd.Flags().String("key-name", "", "SAS key name")
	genTokenCmd.Flags().String("key", "", "SAS key value")
	genTokenCmd.Flags().Int("hours", 1, "Token validity in hours")
	genTokenCmd.MarkFlagRequired("entity")
	genTokenCmd.MarkFlagRequired("key-name")
	genTokenCmd.MarkFlagRequired("key")
}
