package cli

import (
	"fmt"

	"github.com/NsovoBaloyi/punch-bus/pkg/auth"
	"github.com/fatih/color"
	"github.com/rodaine/table"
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
		active, _ := cmd.Flags().GetBool("active")

		entity, entityType, err := resolveEntity(queue, topic)
		if err != nil {
			return err
		}

		results, err := auth.TestPermissions(c, entity, entityType, active)
		if err != nil {
			return fmt.Errorf("testing permissions failed: %w", err)
		}

		headerFmt := color.New(color.FgCyan, color.Bold).SprintfFunc()
		tbl := table.New("Operation", "Allowed")
		tbl.WithHeaderFormatter(headerFmt)

		for op, allowed := range results {
			status := color.RedString("NO")
			if allowed {
				status = color.GreenString("YES")
			}
			tbl.AddRow(op, status)
		}
		fmt.Printf("\nPermission Test: %s/%s\n", entityType, entity)
		tbl.Print()
		fmt.Println()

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
		policies, err := auth.EnumerateSASPolicies(c)
		if err != nil {
			return fmt.Errorf("enumerating SAS policies failed: %w", err)
		}

		if len(policies) == 0 {
			color.Yellow("No entity-level SAS policies found (or no permission to read them)\n")
			return nil
		}

		headerFmt := color.New(color.FgCyan, color.Bold).SprintfFunc()
		tbl := table.New("Entity Type", "Entity", "Key Name", "Rights", "Primary Key")
		tbl.WithHeaderFormatter(headerFmt)

		for _, p := range policies {
			rights := ""
			for i, rt := range p.Rights {
				if i > 0 {
					rights += ", "
				}
				rights += rt
			}
			pk := "<hidden>"
			if p.PrimaryKey != "" {
				pk = p.PrimaryKey
				if len(pk) > 12 {
					pk = pk[:12] + "..."
				}
			}
			tbl.AddRow(p.EntityType, p.Entity, p.KeyName, rights, pk)
		}

		fmt.Println()
		color.New(color.FgWhite, color.Bold).Println("═══ SAS Policies ═══")
		tbl.Print()
		fmt.Println()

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
		token := auth.GenerateSASToken(namespace, entity, keyName, key, hours)
		color.Green("Generated SAS Token:")
		fmt.Println(token)
		return nil
	},
}

func init() {
	rootCmd.AddCommand(authCmd)
	authCmd.AddCommand(testPermsCmd, enumSASCmd, genTokenCmd)

	testPermsCmd.Flags().StringP("queue", "q", "", "Queue to test")
	testPermsCmd.Flags().StringP("topic", "t", "", "Topic to test")
	testPermsCmd.Flags().Bool("active", false, "Perform active/destructive probe actions (send/consume messages)")

	genTokenCmd.Flags().StringP("entity", "e", "", "Entity path")
	genTokenCmd.Flags().String("key-name", "", "SAS key name")
	genTokenCmd.Flags().String("key", "", "SAS key value")
	genTokenCmd.Flags().Int("hours", 1, "Token validity in hours")
	genTokenCmd.MarkFlagRequired("entity")
	genTokenCmd.MarkFlagRequired("key-name")
	genTokenCmd.MarkFlagRequired("key")
}
