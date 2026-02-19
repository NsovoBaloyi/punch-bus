package connection

import (
	"context"
	"fmt"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/messaging/azservicebus"
	"github.com/Azure/azure-sdk-for-go/sdk/messaging/azservicebus/admin"
)

type Config struct {
	Namespace    string
	ConnString   string
	TenantID     string
	ClientID     string
	ClientSecret string
	SASKeyName   string
	SASKey       string
	DefaultCred  bool
}

// SBConnection wraps Azure Service Bus clients.
type SBConnection struct {
	Config      Config
	client      *azservicebus.Client
	adminClient *admin.Client
}

// New creates a new SBConnection from config.
func New(cfg Config) *SBConnection {
	return &SBConnection{Config: cfg}
}

// Validate checks that enough configuration was provided to connect.
func (c *SBConnection) Validate() error {

	// A connection string is fully self-contained.
	if c.Config.ConnString != "" {
		return nil
	}

	if c.Config.ConnString != "" {
		return nil
	}

	// Every other method requires a namespace.
	hasNamespace := c.Config.Namespace != ""

	if !hasNamespace {
		return fmt.Errorf("--namespace is required if not using --connection-string")
	}

	if c.Config.SASKeyName != "" && c.Config.SASKey != "" {

		return nil
	}
	if c.Config.ClientID != "" && c.Config.ClientSecret != "" && c.Config.TenantID != "" {

		return nil
	}
	if c.Config.DefaultCred {

		return nil
	}

	// Nothing provided at all.
	return fmt.Errorf("no credentials provided\n\n" +
		"Authenticate using one of the following:\n" +
		"  --connection-string <cs>\n" +
		"  --default-cred --namespace <ns>  (uses DefaultAzureCredential.)\n" +
		"  --sas-key-name <n> --sas-key <k> --namespace <ns>\n" +
		"  --tenant-id <t> --client-id <c> --client-secret <s> --namespace <ns>\n\n" +
		"To log in interactively first:\n" +
		"  Azure CLI:        az login\n" +
		"  Azure PowerShell: Connect-AzAccount")

}

// FQNS returns the fully qualified namespace.
func (c *SBConnection) FQNS() string {
	ns := c.Config.Namespace
	if len(ns) > 0 && ns[len(ns)-1] == '/' {
		ns = ns[:len(ns)-1]
	}
	if strings.Contains(ns, ".servicebus.windows.net") {
		return ns
	}
	return ns + ".servicebus.windows.net"
}

func (c *SBConnection) buildConnectionString() string {
	if c.Config.ConnString != "" {
		return c.Config.ConnString
	}
	if c.Config.SASKeyName != "" && c.Config.SASKey != "" {
		return fmt.Sprintf(
			"Endpoint=sb://%s/;SharedAccessKeyName=%s;SharedAccessKey=%s",
			c.FQNS(), c.Config.SASKeyName, c.Config.SASKey,
		)
	}
	return ""
}

// GetClient returns an azservicebus.Client.
func (c *SBConnection) GetClient() (*azservicebus.Client, error) {
	if c.client != nil {
		return c.client, nil
	}

	cs := c.buildConnectionString()
	if cs != "" {
		client, err := azservicebus.NewClientFromConnectionString(cs, nil)
		if err != nil {
			//gologger.Error().Msgf("Error creating client from connection string: %s", err)
			return nil, fmt.Errorf("client from connection string: %w", err)
		}
		c.client = client
		return c.client, nil
	}

	cred, err := c.getCredential()
	if err != nil {
		return nil, err
	}

	client, err := azservicebus.NewClient(c.FQNS(), cred, nil)
	if err != nil {
		//gologger.Error().Msgf("Error creating client from credential: %s", err)
		return nil, fmt.Errorf("client from credential: %w", err)
	}

	c.client = client
	return c.client, nil
}

// GetAdminClient returns an admin.Client.
func (c *SBConnection) GetAdminClient() (*admin.Client, error) {
	if c.adminClient != nil {
		return c.adminClient, nil
	}

	cs := c.buildConnectionString()
	if cs != "" {
		ac, err := admin.NewClientFromConnectionString(cs, nil)
		if err != nil {
			//gologger.Error().Msgf("Error creating admin client from connection string: %s", err)
			return nil, fmt.Errorf("admin client from connection string: %w", err)
		}

		c.adminClient = ac
		return c.adminClient, nil
	}

	cred, err := c.getCredential()
	if err != nil {
		return nil, err
	}
	ac, err := admin.NewClient(c.FQNS(), cred, nil)
	if err != nil {
		//gologger.Error().Msgf("Error creating admin client from credential: %s", err)
		return nil, fmt.Errorf("admin client from credential: %w", err)
	}
	c.adminClient = ac
	return c.adminClient, nil
}

func (c *SBConnection) getCredential() (azcore.TokenCredential, error) {
	if c.Config.ClientID != "" && c.Config.ClientSecret != "" && c.Config.TenantID != "" {
		cred, err := azidentity.NewClientSecretCredential(
			c.Config.TenantID, c.Config.ClientID, c.Config.ClientSecret, nil,
		)

		if err != nil {
			//gologger.Error().Msgf("Error creating ClientSecretCredential: %s", err)
			return nil, fmt.Errorf("client secret credential: %w", err)
		}

		return cred, nil
		//gologger.Info().Msgf("[*] Using ClientSecretCredential")
		// For service principal, we'd use ClientSecretCredential
		// but return DefaultAzureCredential which picks it up from env
	}

	cred, err := azidentity.NewDefaultAzureCredential(nil)
	if err != nil {
		return nil, fmt.Errorf("no valid Azure credential found\n\n"+
			"Log in using one of the following:\n"+
			"  Azure CLI:        az login\n"+
			"  Azure PowerShell: Connect-AzAccount\n\n"+
			"Or provide explicit credentials:\n"+
			"  --connection-string, --sas-key-name/--sas-key, or --tenant-id/--client-id/--client-secret\n\n"+
			"Underlying error: %w", err)
	}
	return cred, nil
}

func (c *SBConnection) Close() {
	if c.client != nil {
		c.client.Close(context.Background())
	}
}
