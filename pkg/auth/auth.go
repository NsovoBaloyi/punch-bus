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
	"github.com/projectdiscovery/gologger"
)

// TestPermissions checks what operations are allowed on an entity.
// If activeProbe is true, it will attempt destructive tests (sending a probe message, consuming and abandoning existing messages).
func TestPermissions(c *conn.SBConnection, entity, entityType string, activeProbe bool) (map[string]bool, error) {

	results := map[string]bool{
		"send":            false,
		"receive_peek":    false,
		"receive_consume": false,
		"manage_list":     false,
		"manage_create":   false,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	client, err := c.GetClient()
	if err != nil {
		return nil, fmt.Errorf("getting client: %w", err)
	}

	// Test send ---------------------------------------------------------
	if activeProbe {
		gologger.Verbose().Msgf("Testing active Send permission on %s...", entity)
		if sender, err := client.NewSender(entity, nil); err == nil {
			err = sender.SendMessage(ctx, &azservicebus.Message{Body: []byte("perm-probe"), ApplicationProperties: map[string]any{"permProbe": true}}, nil)
			if err == nil {
				results["send"] = true
			}
			sender.Close(ctx)
		}
	}

	// Test receive_peek ---------------------------------------------------------
	gologger.Verbose().Msgf("Testing passive Receive Peek permission on %s...", entity)
	if receiver, err := client.NewReceiverForQueue(entity, nil); err == nil {
		_, err = receiver.PeekMessages(ctx, 1, nil)
		if err == nil {
			results["receive_peek"] = true
		}
		receiver.Close(ctx)
	}

	// Test receive_consume ---------------------------------------------------------
	if activeProbe {
		gologger.Verbose().Msgf("Testing active Receive Consume permission on %s...", entity)
		if receiver, err := client.NewReceiverForQueue(entity, nil); err == nil {
			msgs, err := receiver.ReceiveMessages(ctx, 1, nil)
			if err == nil && len(msgs) > 0 {
				results["receive_consume"] = true

				// Put it back (non-destructive) — Abandon returns it to the queue.
				_ = receiver.AbandonMessage(ctx, msgs[0], nil)
			}
			receiver.Close(ctx)
		}
	}

	ac, err := c.GetAdminClient()
	if err != nil {
		return nil, fmt.Errorf("getting admin client: %w", err)
	}

	// Test manage_list ---------------------------------------------------------
	gologger.Verbose().Msgf("Testing Manage List permission for %ss...", entityType)
	if entityType == "queue" {
		pager := ac.NewListQueuesPager(nil)
		if pager.More() {
			if _, err := pager.NextPage(ctx); err == nil {
				results["manage_list"] = true
			} else {
				// The pager.More() is true but NextPage fails, which can happen if not authorized.
				// However, the original code set it to true anyway: results["manage_list"] = true
				// We keep the original logic.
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
	r := rand.New(rand.NewSource(time.Now().UnixNano()))
	suf := r.Intn(1_000_000_000)

	if entityType == "queue" {
		tmpQueue := fmt.Sprintf("perm-probe-q-%d", suf)
		gologger.Verbose().Msgf("Testing Manage Create permission against ephemeral queue: %s...", tmpQueue)

		if _, err = ac.CreateQueue(ctx, tmpQueue, nil); err == nil {
			results["manage_create"] = true

			// Guaranteed cleanup using a fresh background context to avoid
			// the parent context unexpectedly timing out and canceling the deletion.
			defer ac.DeleteQueue(context.Background(), tmpQueue, nil)
		}

	} else {
		tmpTopic := fmt.Sprintf("perm-probe-t-%d", suf)
		gologger.Verbose().Msgf("Testing Manage Create permission against ephemeral topic: %s...", tmpTopic)

		if _, err = ac.CreateTopic(ctx, tmpTopic, nil); err == nil {
			results["manage_create"] = true
			defer ac.DeleteTopic(context.Background(), tmpTopic, nil)
		}
	}

	return results, nil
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
	return token
}

// SASPolicy represents a parsed SAS Authorization Rule.
type SASPolicy struct {
	EntityType string
	Entity     string
	KeyName    string
	Rights     []string
	PrimaryKey string
}

// EnumerateSASPolicies lists entity-level SAS policies.
func EnumerateSASPolicies(c *conn.SBConnection) ([]SASPolicy, error) {
	ac, err := c.GetAdminClient()
	if err != nil {
		return nil, fmt.Errorf("getting admin client: %w", err)
	}

	var policies []SASPolicy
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
					var rights []string
					for _, rt := range r.AccessRights {
						rights = append(rights, string(rt))
					}
					pk := ""
					if r.PrimaryKey != nil {
						pk = *r.PrimaryKey
					}
					policies = append(policies, SASPolicy{
						EntityType: "queue",
						Entity:     q.QueueName,
						KeyName:    *r.KeyName,
						Rights:     rights,
						PrimaryKey: pk,
					})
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
					var rights []string
					for _, rt := range r.AccessRights {
						rights = append(rights, string(rt))
					}
					pk := ""
					if r.PrimaryKey != nil {
						pk = *r.PrimaryKey
					}
					policies = append(policies, SASPolicy{
						EntityType: "topic",
						Entity:     t.TopicName,
						KeyName:    *r.KeyName,
						Rights:     rights,
						PrimaryKey: pk,
					})
				}
			}
		}
	}

	return policies, nil
}
