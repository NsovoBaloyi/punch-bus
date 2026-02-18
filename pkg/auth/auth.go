package auth

import (
	"context"
	"fmt"
	"math/rand"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/messaging/azservicebus"
	conn "github.com/NsovoBaloyi/punch-bus/pkg/connection"
	"github.com/projectdiscovery/gologger"
)

func TestPermissions(ctx context.Context, cn *conn.SBConnection, namespace, entity, entityType string) map[string]bool {

	results := map[string]bool{
		"send":                 false,
		"receive_peek":         false,
		"receive_consume":      false,
		"manage_list_queues":   false,
		"manage_list_topics":   false,
		"manage_create_queues": false,
		"manage_create_topics": false,
	}

	gologger.Info().Msg("Auth 1")

	// Test Send
	func() {
		gologger.Info().Msg("Auth 2")

		c, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		gologger.Info().Msg("Auth 3")

		//defer func() { recover() }()
		client, err := cn.GetClient()
		gologger.Info().Msg("Auth 4")
		if err != nil {
			gologger.Info().Msg("Auth 5")
			return
		}
		gologger.Info().Msgf("Auth 6 %s	", client)

		sender, err := client.NewSender(entity, nil)

		if err != nil {
			return
		}

		defer sender.Close(c)
		err = sender.SendMessage(c, &azservicebus.Message{Body: []byte("perm-probe"), ApplicationProperties: map[string]any{"permProbe": true}}, nil)
		if err == nil {
			results["send"] = true

		}
	}()

	// Test Receive (Peek) ---------------------------------------------------------
	func() {
		//defer func() { recover() }()
		c, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()

		client, err := cn.GetClient()
		if err != nil {
			return
		}

		receiver, err := client.NewReceiverForQueue(entity, nil)
		if err != nil {
			return
		}

		defer receiver.Close(c)

		_, err = receiver.PeekMessages(c, 1, nil)
		if err == nil {
			results["receive_peek"] = true
		}

	}()

	// Test Receive (Consume) ---------------------------------------------------------

	func() {
		c, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()

		client, err := cn.GetClient()
		if err != nil {
			return
		}

		receiver, err := client.NewReceiverForQueue(entity, nil)
		if err != nil {
			return
		}

		defer receiver.Close(c)

		msgs, err := receiver.ReceiveMessages(c, 1, nil) // blocks until 1 msg or ctx cancelled
		if err != nil {
			// If empty queue, you'll often see ctx deadline exceeded; treat as "unknown", not false.
			return
		}

		// We successfully consumed a message -> prove we can receive
		results["receive_consume"] = true

		// Put it back (non-destructive) — Abandon returns it to the queue.
		// If abandon fails, you still proved "receive", but record the error.
		if len(msgs) > 0 {
			if abErr := receiver.AbandonMessage(context.Background(), msgs[0], nil); abErr != nil {

				gologger.Warning().Msgf("Received message but failed to abandon: %s", abErr)
			}
		}
	}()

	// Test Manage - List
	func() {

		c, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()

		admin_client, err := cn.GetAdminClient()
		if err != nil {
			return
		}

		/*defer func() { recover() }()
		admin_client, err := cn.GetAdminClient()
		if err != nil {
			return
		}*/

		if entityType == "queue" {
			pager := admin_client.NewListQueuesPager(nil)
			if pager.More() {
				_, err := pager.NextPage(c)
				if err == nil {
					results["manage_list_queues"] = true
				}
			} else {
				results["manage_list_queues"] = true
			}
		} else {
			pager := admin_client.NewListTopicsPager(nil)

			if pager.More() {
				_, err := pager.NextPage(c)
				if err == nil {
					results["manage_list_topics"] = true
				}
			} else {
				results["manage_list_topics"] = true
			}
		}
	}()

	//Test Manage - Create ---------------------------------------------------------

	func() {

		c, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()

		admin_client, err := cn.GetAdminClient()
		if err != nil {
			return
		}

		r := rand.New(rand.NewSource(time.Now().UnixNano()))
		suf := r.Intn(1_000_000_000)

		if entityType == "queue" {

			tmpQueue := fmt.Sprintf("perm-probe-q-%d", suf)

			if _, err = admin_client.CreateQueue(c, tmpQueue, nil); err == nil {
				results["manage_create_queues"] = true
				// best-effort cleanup
				_, _ = admin_client.DeleteQueue(context.Background(), tmpQueue, nil)
			}
		} else {
			tmpTopic := fmt.Sprintf("perm-probe-t-%d", suf)
			//tmpSub := fmt.Sprintf("perm-probe-s-%d", suf)

			if _, err = admin_client.CreateTopic(c, tmpTopic, nil); err == nil {
				results["manage_create_topics"] = true
				// best-effort cleanup
				_, _ = admin_client.DeleteTopic(context.Background(), tmpTopic, nil)
			}

			/*else {

			if _, err := admin_client.CreateSubscription(c, tmpTopic, tmpSub, nil); err == nil {
				results["manage_create_topics"] = true
				// best-effort cleanup
				_, _ = admin_client.DeleteTopic(context.Background(), tmpTopic, nil)
			}
			}	*/

		}

	}()

	return results
}
