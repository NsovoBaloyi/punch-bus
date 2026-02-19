package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"math/rand"
	"net/url"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/messaging/azservicebus"
	conn "github.com/NsovoBaloyi/punch-bus/pkg/connection"
	"github.com/fatih/color"
	"github.com/projectdiscovery/gologger"
	"github.com/rodaine/table"
)

// TestPermissions checks what operations are allowed on an entity.
func TestPermissions(c *conn.SBConnection, entity, entityType string) map[string]bool {

	results := map[string]bool{
		"send":            false,
		"receive_peek":    false,
		"receive_consume": false,
		"manage_list":     false,
		"manage_create":   false,
	}

	//ctx := context.Background()
	/*
			overall, overallCancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer overallCancel()

		pager := adminClient.NewListQueuesPager(nil)

		for pager.More() {
		    pageCtx, pageCancel := context.WithTimeout(overall, 30*time.Second)
		    page, err := pager.NextPage(pageCtx)
		    pageCancel()*/

	//Come back to this
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	client, err := c.GetClient()
	if err != nil {

		//TODO
		return nil
	}

	// Test send ---------------------------------------------------------
	gologger.Info().Msg("Checking send...")
	if sender, err := client.NewSender(entity, nil); err == nil {
		defer sender.Close(ctx)

		err = sender.SendMessage(ctx, &azservicebus.Message{Body: []byte("perm-probe"), ApplicationProperties: map[string]any{"permProbe": true}}, nil)
		if err == nil {
			results["send"] = true
		}
	}

	// Test receive_peek ---------------------------------------------------------
	///Implement for topics/subscriptions as well
	gologger.Info().Msg("Checking receive_peek...")
	if receiver, err := client.NewReceiverForQueue(entity, nil); err == nil {
		defer receiver.Close(ctx)

		_, err = receiver.PeekMessages(ctx, 1, nil)
		if err == nil {
			results["receive_peek"] = true
		}
	}

	// Test receive_consume ---------------------------------------------------------
	///Implement for topics/subscriptions as well
	gologger.Info().Msg("Checking receive_consume...")
	if receiver, err := client.NewReceiverForQueue(entity, nil); err == nil {
		defer receiver.Close(ctx)

		msgs, err := receiver.ReceiveMessages(ctx, 1, nil) // blocks until 1 msg or ctx cancelled - need to reimplement?
		if err == nil && len(msgs) > 0 {
			results["receive_consume"] = true

			// Put it back (non-destructive) — Abandon returns it to the queue.
			if abErr := receiver.AbandonMessage(ctx, msgs[0], nil); abErr != nil {

				gologger.Warning().Msgf("Received message but failed to abandon: %s", abErr)
			}
		}
	}

	ac, err := c.GetAdminClient()
	if err != nil {

		//TODO
		return nil
	}

	// Test manage_list ---------------------------------------------------------
	gologger.Info().Msg("Checking manage_list...")
	if entityType == "queue" {
		pager := ac.NewListQueuesPager(nil)
		if pager.More() {
			if _, err := pager.NextPage(ctx); err == nil {
				results["manage_list"] = true
			} else {
				results["manage_list"] = true
			}
		}
	} else {
		pager := ac.NewListTopicsPager(nil)
		if pager.More() {
			if _, err := pager.NextPage(ctx); err == nil {
				results["manage_list"] = true
			} else {
				results["manage_list"] = true
			}
		}
	}

	// Test manage_create ---------------------------------------------------------
	gologger.Info().Msg("Checking manage_create...")
	r := rand.New(rand.NewSource(time.Now().UnixNano()))
	suf := r.Intn(1_000_000_000)

	if entityType == "queue" {
		tmpQueue := fmt.Sprintf("perm-probe-q-%d", suf)

		if _, err = ac.CreateQueue(ctx, tmpQueue, nil); err == nil {
			results["manage_create"] = true
			// best-effort cleanup
			_, _ = ac.DeleteQueue(ctx, tmpQueue, nil)
		}

	} else {
		tmpTopic := fmt.Sprintf("perm-probe-t-%d", suf)

		if _, err = ac.CreateTopic(ctx, tmpTopic, nil); err == nil {
			results["manage_create"] = true
			// best-effort cleanup
			_, _ = ac.DeleteTopic(ctx, tmpTopic, nil)
		}
	}

	// Print results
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

	return results
}

// GenerateSASToken creates a SAS token for a given entity.
func GenerateSASToken(namespace, entity, keyName, key string, expiryHours int) string {
	uri := url.QueryEscape(fmt.Sprintf("https://%s.servicebus.windows.net/%s", namespace, entity))
	expiry := time.Now().UTC().Add(time.Duration(expiryHours) * time.Hour).Unix()

	stringToSign := fmt.Sprintf("%s\n%d", uri, expiry)

	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(stringToSign))
	signature := url.QueryEscape(base64.StdEncoding.EncodeToString(mac.Sum(nil)))

	token := fmt.Sprintf("SharedAccessSignature sr=%s&sig=%s&se=%d&skn=%s", uri, signature, expiry, keyName)
	color.Green("Generated SAS Token:")
	fmt.Println(token)
	return token
}

// EnumerateSASPolicies lists entity-level SAS policies.
func EnumerateSASPolicies(c *conn.SBConnection) {
	ac, err := c.GetAdminClient()
	if err != nil {
		color.Red("Failed to get admin client: %v", err)
		return
	}

	headerFmt := color.New(color.FgCyan, color.Bold).SprintfFunc()
	tbl := table.New("Entity Type", "Entity", "Key Name", "Rights", "Primary Key")
	tbl.WithHeaderFormatter(headerFmt)

	found := 0
	ctx := context.Background()

	// Queue policies
	qPager := ac.NewListQueuesPager(nil)
	for qPager.More() {
		page, err := qPager.NextPage(ctx)
		if err != nil {
			break
		}
		for _, q := range page.Queues {
			if q.AuthorizationRules != nil {
				for _, r := range q.AuthorizationRules {
					rights := ""
					for _, rt := range r.AccessRights {
						if rights != "" {
							rights += ", "
						}
						rights += string(rt)
					}
					pk := "<hidden>"
					if r.PrimaryKey != nil && *r.PrimaryKey != "" {
						pk = (*r.PrimaryKey)[:min(12, len(*r.PrimaryKey))] + "..."
					}
					tbl.AddRow("queue", q.QueueName, *r.KeyName, rights, pk)
					found++
				}
			}
		}
	}

	// Topic policies
	tPager := ac.NewListTopicsPager(nil)
	for tPager.More() {
		page, err := tPager.NextPage(ctx)
		if err != nil {
			break
		}
		for _, t := range page.Topics {
			if t.AuthorizationRules != nil {
				for _, r := range t.AuthorizationRules {
					rights := ""
					for _, rt := range r.AccessRights {
						if rights != "" {
							rights += ", "
						}
						rights += string(rt)
					}
					pk := "<hidden>"
					if r.PrimaryKey != nil && *r.PrimaryKey != "" {
						pk = (*r.PrimaryKey)[:min(12, len(*r.PrimaryKey))] + "..."
					}
					tbl.AddRow("topic", t.TopicName, *r.KeyName, rights, pk)
					found++
				}
			}
		}
	}

	if found > 0 {
		fmt.Println()
		color.New(color.FgWhite, color.Bold).Println("═══ SAS Policies ═══")
		tbl.Print()
	} else {
		color.Yellow("No entity-level SAS policies found (or no permission to read them)")
	}
	fmt.Println()
}
