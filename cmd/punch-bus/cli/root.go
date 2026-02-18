package cli

import (
	"github.com/spf13/cobra"
)

var rootCmd = &cobra.Command{
	Use:   "punch-bus",
	Short: "punch-bus is a CLI tool to test Azure Service Bus",
	Long:  "punch-bus is a small utility inspired by punch-q, designed to support security testing on Azure Service Bus.",
}

func Execute() error {
	return rootCmd.Execute()
}
