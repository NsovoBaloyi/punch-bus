package messages

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	conn "github.com/NsovoBaloyi/punch-bus/pkg/connection"
	"github.com/fatih/color"
	"github.com/projectdiscovery/gologger"

	"github.com/Azure/azure-sdk-for-go/sdk/messaging/azservicebus"
)

// MessageInfo holds extracted message data.
type MessageInfo struct {
	MessageID      string            `json:"message_id"`
	Body           string            `json:"body"`
	ContentType    string            `json:"content_type"`
	Subject        string            `json:"subject"`
	CorrelationID  string            `json:"correlation_id"`
	SessionID      string            `json:"session_id"`
	EnqueuedTime   string            `json:"enqueued_time"`
	SequenceNumber int64             `json:"sequence_number"`
	AppProperties  map[string]string `json:"application_properties"`
	TimeToLive     string            `json:"time_to_live"`
}

// SniffMessages peeks at messages without consuming them.
func SniffMessages(c *conn.SBConnection, entity, entityType, subscription string, maxMessages int, saveFile string) ([]MessageInfo, error) {
	client, err := c.GetClient()
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	var receiver *azservicebus.Receiver

	switch entityType {
	case "queue":
		receiver, err = client.NewReceiverForQueue(entity, &azservicebus.ReceiverOptions{
			ReceiveMode: azservicebus.ReceiveModePeekLock,
		})
	case "topic":
		if subscription == "" {
			return nil, fmt.Errorf("subscription name required for topic")
		}
		receiver, err = client.NewReceiverForSubscription(entity, subscription, &azservicebus.ReceiverOptions{
			ReceiveMode: azservicebus.ReceiveModePeekLock,
		})
	case "deadletter":
		receiver, err = client.NewReceiverForQueue(entity, &azservicebus.ReceiverOptions{
			ReceiveMode: azservicebus.ReceiveModePeekLock,
			SubQueue:    azservicebus.SubQueueDeadLetter,
		})
	default:
		return nil, fmt.Errorf("unknown entity type: %s", entityType)
	}
	if err != nil {
		return nil, fmt.Errorf("creating receiver: %w", err)
	}
	defer receiver.Close(ctx)

	gologger.Verbose().Msgf("Peeking up to %d messages from %s: %s...", maxMessages, entityType, entity)
	peeked, err := receiver.PeekMessages(ctx, maxMessages, nil)
	if err != nil {
		return nil, fmt.Errorf("peeking messages: %w", err)
	}

	var msgs []MessageInfo
	for _, m := range peeked {
		msgs = append(msgs, extractMessageInfo(m))
	}

	if saveFile != "" {
		if err := saveMessages(msgs, saveFile); err != nil {
			return msgs, fmt.Errorf("saving messages: %w", err)
		}
		color.Green("Saved %d messages to %s", len(msgs), saveFile)
	}

	PrintMessages(msgs)
	return msgs, nil
}

// DumpMessages consumes messages destructively.
func DumpMessages(c *conn.SBConnection, entity, entityType, subscription string, maxMessages int, timeout time.Duration, saveFile string) ([]MessageInfo, error) {
	client, err := c.GetClient()
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	var receiver *azservicebus.Receiver

	switch entityType {
	case "queue":
		receiver, err = client.NewReceiverForQueue(entity, &azservicebus.ReceiverOptions{
			ReceiveMode: azservicebus.ReceiveModeReceiveAndDelete,
		})
	case "topic":
		if subscription == "" {
			return nil, fmt.Errorf("subscription name required for topic")
		}
		receiver, err = client.NewReceiverForSubscription(entity, subscription, &azservicebus.ReceiverOptions{
			ReceiveMode: azservicebus.ReceiveModeReceiveAndDelete,
		})
	default:
		return nil, fmt.Errorf("unknown entity type: %s", entityType)
	}
	if err != nil {
		return nil, fmt.Errorf("creating receiver: %w", err)
	}
	defer receiver.Close(ctx)

	ctxTimeout, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	gologger.Verbose().Msgf("Destructively receiving up to %d messages from %s: %s...", maxMessages, entityType, entity)
	received, err := receiver.ReceiveMessages(ctxTimeout, maxMessages, nil)
	if err != nil {
		return nil, fmt.Errorf("receiving messages: %w", err)
	}

	var msgs []MessageInfo
	for _, m := range received {
		msgs = append(msgs, extractMessageInfo(m))
	}

	color.Red("DESTRUCTIVE: Consumed %d messages", len(msgs))

	if saveFile != "" {
		if err := saveMessages(msgs, saveFile); err != nil {
			return msgs, fmt.Errorf("saving messages: %w", err)
		}
		color.Green("Saved %d messages to %s", len(msgs), saveFile)
	}

	PrintMessages(msgs)
	return msgs, nil
}

// InjectMessage sends crafted messages to a queue or topic.
func InjectMessage(c *conn.SBConnection, entity, entityType, body, contentType, subject, correlationID, messageID, sessionID string, customProps map[string]string, count int) error {
	client, err := c.GetClient()
	if err != nil {
		return err
	}

	ctx := context.Background()
	sender, err := client.NewSender(entity, nil)
	if err != nil {
		return fmt.Errorf("creating sender: %w", err)
	}
	defer sender.Close(ctx)

	gologger.Verbose().Msgf("Injecting %d messages into %s: %s...", count, entityType, entity)

	for i := 0; i < count; i++ {
		msg := &azservicebus.Message{
			Body: []byte(body),
		}
		if contentType != "" {
			msg.ContentType = &contentType
		}
		if subject != "" {
			msg.Subject = &subject
		}
		if correlationID != "" {
			msg.CorrelationID = &correlationID
		}
		if messageID != "" {
			mid := messageID
			if count > 1 {
				mid = fmt.Sprintf("%s-%d", messageID, i)
			}
			msg.MessageID = &mid
		}
		if sessionID != "" {
			msg.SessionID = &sessionID
		}
		if len(customProps) > 0 {
			props := make(map[string]interface{})
			for k, v := range customProps {
				props[k] = v
			}
			msg.ApplicationProperties = props
		}

		if err := sender.SendMessage(ctx, msg, nil); err != nil {
			return fmt.Errorf("sending message %d: %w", i, err)
		}
	}

	color.Green("Injected %d message(s) into %s '%s'", count, entityType, entity)
	return nil
}

// FloodMessages floods a queue or topic with messages.
func FloodMessages(c *conn.SBConnection, entity, entityType, body string, count, batchSize int) error {
	client, err := c.GetClient()
	if err != nil {
		return err
	}

	ctx := context.Background()
	sender, err := client.NewSender(entity, nil)
	if err != nil {
		return fmt.Errorf("creating sender: %w", err)
	}
	defer sender.Close(ctx)

	gologger.Verbose().Msgf("Beginning to flood %s: %s with %d messages (batch size: %d)...", entityType, entity, count, batchSize)

	sent := 0
	for sent < count {
		batch, err := sender.NewMessageBatch(ctx, nil)
		if err != nil {
			return fmt.Errorf("creating batch: %w", err)
		}

		for i := 0; i < batchSize && sent+i < count; i++ {
			err := batch.AddMessage(&azservicebus.Message{Body: []byte(body)}, nil)
			if err != nil {
				break
			}
		}

		if err := sender.SendMessageBatch(ctx, batch, nil); err != nil {
			return fmt.Errorf("sending batch: %w", err)
		}

		sent += int(batch.NumMessages())
		fmt.Printf("\r  Sent %d/%d...", sent, count)
	}

	fmt.Println()
	color.Red("Flooded %s '%s' with %d messages", entityType, entity, sent)
	return nil
}

// ReplayMessages replays previously captured messages from a JSON file.
func ReplayMessages(c *conn.SBConnection, sourceFile, targetEntity, entityType string) error {
	data, err := os.ReadFile(sourceFile)
	if err != nil {
		return fmt.Errorf("reading file: %w", err)
	}

	var msgs []MessageInfo
	if err := json.Unmarshal(data, &msgs); err != nil {
		return fmt.Errorf("parsing messages: %w", err)
	}

	client, err := c.GetClient()
	if err != nil {
		return err
	}

	ctx := context.Background()
	sender, err := client.NewSender(targetEntity, nil)
	if err != nil {
		return fmt.Errorf("creating sender: %w", err)
	}
	defer sender.Close(ctx)

	gologger.Verbose().Msgf("Replaying %d captured messages into %s: %s...", len(msgs), entityType, targetEntity)

	for _, m := range msgs {
		msg := &azservicebus.Message{Body: []byte(m.Body)}
		if m.ContentType != "" {
			msg.ContentType = &m.ContentType
		}
		if m.Subject != "" {
			msg.Subject = &m.Subject
		}
		if m.CorrelationID != "" {
			msg.CorrelationID = &m.CorrelationID
		}
		if len(m.AppProperties) > 0 {
			props := make(map[string]interface{})
			for k, v := range m.AppProperties {
				props[k] = v
			}
			msg.ApplicationProperties = props
		}
		if err := sender.SendMessage(ctx, msg, nil); err != nil {
			color.Red("Failed to replay message %s: %v", m.MessageID, err)
		}
	}

	color.Green("Replayed %d messages to %s '%s'", len(msgs), entityType, targetEntity)
	return nil
}

func extractMessageInfo(m *azservicebus.ReceivedMessage) MessageInfo {
	mi := MessageInfo{
		SequenceNumber: *m.SequenceNumber,
	}

	if m.Body != nil {
		mi.Body = string(m.Body)
	}
	if m.MessageID != "" {
		mi.MessageID = m.MessageID
	}
	if m.ContentType != nil {
		mi.ContentType = *m.ContentType
	}
	if m.Subject != nil {
		mi.Subject = *m.Subject
	}
	if m.CorrelationID != nil {
		mi.CorrelationID = *m.CorrelationID
	}
	if m.SessionID != nil {
		mi.SessionID = *m.SessionID
	}
	if m.EnqueuedTime != nil {
		mi.EnqueuedTime = m.EnqueuedTime.String()
	}
	if m.TimeToLive != nil {
		mi.TimeToLive = m.TimeToLive.String()
	}
	if m.ApplicationProperties != nil {
		mi.AppProperties = make(map[string]string)
		for k, v := range m.ApplicationProperties {
			mi.AppProperties[k] = fmt.Sprintf("%v", v)
		}
	}
	return mi
}

func saveMessages(msgs []MessageInfo, path string) error {
	data, err := json.MarshalIndent(msgs, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0644)
}

// PrintMessages prints messages to console.
func PrintMessages(msgs []MessageInfo) {
	if len(msgs) == 0 {
		color.Yellow("No messages found")
		return
	}

	cyan := color.New(color.FgCyan, color.Bold)
	for i, m := range msgs {
		cyan.Printf("\n── Message %d ──\n", i+1)
		fmt.Printf("  ID:             %s\n", m.MessageID)
		fmt.Printf("  Sequence:       %d\n", m.SequenceNumber)
		fmt.Printf("  Content-Type:   %s\n", m.ContentType)
		fmt.Printf("  Subject:        %s\n", m.Subject)
		fmt.Printf("  Correlation ID: %s\n", m.CorrelationID)
		fmt.Printf("  Session ID:     %s\n", m.SessionID)
		fmt.Printf("  Enqueued:       %s\n", m.EnqueuedTime)
		fmt.Printf("  TTL:            %s\n", m.TimeToLive)
		if len(m.AppProperties) > 0 {
			propsJSON, _ := json.MarshalIndent(m.AppProperties, "                  ", "  ")
			fmt.Printf("  Properties:     %s\n", string(propsJSON))
		}

		// Attempt JSON pretty print
		body := m.Body
		var parsed interface{}
		if err := json.Unmarshal([]byte(body), &parsed); err == nil {
			pretty, _ := json.MarshalIndent(parsed, "  ", "  ")
			fmt.Printf("  Body:\n  %s\n", string(pretty))
		} else {
			if len(body) > 500 {
				body = body[:500] + "..."
			}
			fmt.Printf("  Body:           %s\n", body)
		}
	}
}
