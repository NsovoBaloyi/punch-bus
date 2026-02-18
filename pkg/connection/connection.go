package connection

import (
	"context"
	"fmt"

	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/messaging/azservicebus"
	"github.com/Azure/azure-sdk-for-go/sdk/messaging/azservicebus/admin"
	"github.com/projectdiscovery/gologger"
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

type SBConnection struct {
	Config      Config
	client      *azservicebus.Client
	adminClient *admin.Client
}

func (c *SBConnection) Close() {
	if c.client != nil {
		c.client.Close(context.Background())
	}
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(s) > 0 && containsImpl(s, substr))
}

func containsImpl(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

// FQNS returns the fully qualified namespace.
func (c *SBConnection) FQNS() string {
	ns := c.Config.Namespace
	if len(ns) > 0 && ns[len(ns)-1] == '/' {
		ns = ns[:len(ns)-1]
	}
	if contains(ns, ".servicebus.windows.net") {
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
			gologger.Error().Msgf("Error creating client from connection string: %s", err)
			//return nil, fmt.Errorf("client from connection string: %w", err)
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
		gologger.Error().Msgf("Error creating client from credential: %s", err)
		//return nil, fmt.Errorf("client from credential: %w", err)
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
			gologger.Error().Msgf("Error creating admin client from connection string: %s", err)
			//return nil, fmt.Errorf("admin client from connection string: %w", err)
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
		gologger.Error().Msgf("Error creating admin client from credential: %s", err)
		//return nil, fmt.Errorf("admin client from credential: %w", err)
	}
	c.adminClient = ac
	return c.adminClient, nil
}

func (c *SBConnection) getCredential() (*azidentity.DefaultAzureCredential, error) {
	if c.Config.ClientID != "" && c.Config.ClientSecret != "" && c.Config.TenantID != "" {
		gologger.Info().Msgf("[*] Using ClientSecretCredential")
		// For service principal, we'd use ClientSecretCredential
		// but return DefaultAzureCredential which picks it up from env
	}
	if c.Config.DefaultCred {
		gologger.Info().Msgf("[*] Using DefaultAzureCredential")
	}
	cred, err := azidentity.NewDefaultAzureCredential(nil)
	if err != nil {

		gologger.Error().Msgf("Error creating credential: %s", err)
		//return nil, fmt.Errorf("default credential: %w", err)
	}
	return cred, nil
}

func New(cfg Config) *SBConnection {
	return &SBConnection{Config: cfg}
}
