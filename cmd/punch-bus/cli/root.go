package cli

import (
	"github.com/NsovoBaloyi/punch-bus/globals"
	"github.com/fatih/color"
	"github.com/spf13/cobra"
)

var (
	connString   string
	defaultCreds bool
	verbose      bool
)

const banner = `
                           .__             ___.
______  __ __  ____   ____ |  |__          \_ |__  __ __  ______
\____ \|  |  \/    \_/ ___\|  |  \   ______ | __ \|  |  \/  ___/
|  |_> >  |  /   |  \  \___|   Y  \ /_____/ | \_\ \  |  /\___ \
|   __/|____/|___|  /\___  >___|  /         |___  /____//____  >
|__|              \/     \/     \/              \/           \/
	    A small utility to test Azure Servie Bus`

var rootCmd = &cobra.Command{
	Use:     "punch-bus",
	Version: globals.PUNCH_BUS_VERSION,
	Short:   "punch-bus is a CLI tool to test Azure Service Bus",
	Long:    "punch-bus is a small utility inspired by punch-q, designed to support security testing on Azure Service Bus.",
	PersistentPreRun: func(cmd *cobra.Command, args []string) {
		red := color.New(color.FgGreen, color.Bold)
		red.Println(banner)
	},
	RunE: func(cmd *cobra.Command, args []string) error {
		return cmd.Usage()
	},
}

func Execute() error {
	return rootCmd.Execute()
}
