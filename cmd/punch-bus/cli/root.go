package cli

import (
	"fmt"
	"os"

	"github.com/NsovoBaloyi/punch-bus/globals"
	conn "github.com/NsovoBaloyi/punch-bus/pkg/connection"
	"github.com/fatih/color"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/spf13/cobra"
)

var (
	namespace    string
	connString   string
	sasKeyName   string
	sasKey       string
	tenantID     string
	clientID     string
	clientSecret string
	defaultCred  bool
	verbose      bool
)

var banner = fmt.Sprintf(`
                           .__             ___.
______  __ __  ____   ____ |  |__          \_ |__  __ __  ______
\____ \|  |  \/    \_/ ___\|  |  \   ______ | __ \|  |  \/  ___/
|  |_> >  |  /   |  \  \___|   Y  \ /_____/ | \_\ \  |  /\___ \
|   __/|____/|___|  /\___  >___|  /         |___  /____//____  >
|__|              \/     \/     \/              \/           \/
	    	    	    v%s
`, globals.PUNCH_BUS_VERSION)

var rootCmd = &cobra.Command{
	Use:           "punch-bus",
	Version:       globals.PUNCH_BUS_VERSION,
	Short:         "A small utility to test Azure Service Bus",
	Long:          "punch-bus is a small utility inspired by punch-q, designed to support security testing on Azure Service Bus.",
	SilenceErrors: true,
	PersistentPreRun: func(cmd *cobra.Command, args []string) {
		if verbose {
			gologger.DefaultLogger.SetMaxLevel(levels.LevelVerbose)
		}

		// Env fallbacks (checked after flag parsing)
		if v := os.Getenv("AZURE_SB_CONNECTION_STRING"); v != "" && connString == "" {
			connString = v
		}
		if v := os.Getenv("AZURE_TENANT_ID"); v != "" && tenantID == "" {
			tenantID = v
		}
		if v := os.Getenv("AZURE_CLIENT_ID"); v != "" && clientID == "" {
			clientID = v
		}
		if v := os.Getenv("AZURE_CLIENT_SECRET"); v != "" && clientSecret == "" {
			clientSecret = v
		}
	},
	Run: func(cmd *cobra.Command, args []string) {
		cmd.Help()
	},
}

func Execute() error {
	if len(os.Args) == 1 || (len(os.Args) > 1 && os.Args[1] != "completion" && os.Args[1] != "__complete") {
		red := color.New(color.FgGreen, color.Bold)
		red.Println(banner)
	}
	return rootCmd.Execute()
}

// newConn creates a new SBConnection from the global CLI flags.
func newConn() *conn.SBConnection {
	return conn.New(conn.Config{
		Namespace: namespace, ConnString: connString,
		SASKeyName: sasKeyName, SASKey: sasKey,
		TenantID: tenantID, ClientID: clientID, ClientSecret: clientSecret,
		DefaultCred: defaultCred,
	})
}

// requireConn creates a connection and validates that credentials are present.
func requireConn() (*conn.SBConnection, error) {
	c := newConn()
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

// resolveEntity picks queue or topic from the two flag values.
func resolveEntity(queue, topic string) (entity, entityType string, err error) {
	if queue != "" {
		return queue, "queue", nil
	}
	if topic != "" {
		return topic, "topic", nil
	}

	gologger.Error().Msgf("specify --queue or --topic")
	return
}

func init() {
	rootCmd.PersistentFlags().StringVarP(&namespace, "namespace", "n", "", "Azure Service Bus namespace")
	rootCmd.PersistentFlags().StringVarP(&connString, "connection-string", "c", "", "Full connection string")
	rootCmd.PersistentFlags().StringVar(&sasKeyName, "sas-key-name", "", "SAS policy name")
	rootCmd.PersistentFlags().StringVar(&sasKey, "sas-key", "", "SAS key value")
	rootCmd.PersistentFlags().StringVar(&tenantID, "tenant-id", "", "AAD tenant ID")
	rootCmd.PersistentFlags().StringVar(&clientID, "client-id", "", "AAD client/app ID")
	rootCmd.PersistentFlags().StringVar(&clientSecret, "client-secret", "", "AAD client secret")
	rootCmd.PersistentFlags().BoolVar(&defaultCred, "default-cred", false, "Use DefaultAzureCredential")
	rootCmd.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "Enable debug logging")
}
