package cli

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/NsovoBaloyi/punch-bus/pkg/messages"
	"github.com/spf13/cobra"
)

var messagesCmd = &cobra.Command{
	Use:   "messages",
	Short: "Sniff, dump, inject, and replay messages",
}

var sniffCmd = &cobra.Command{
	Use:   "sniff",
	Short: "Peek at messages without consuming them",
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := requireConn()
		if err != nil {
			return err
		}
		defer c.Close()

		queue, _ := cmd.Flags().GetString("queue")
		topic, _ := cmd.Flags().GetString("topic")
		sub, _ := cmd.Flags().GetString("subscription")
		dlq, _ := cmd.Flags().GetBool("dlq")
		maxMsg, _ := cmd.Flags().GetInt("max-messages")
		save, _ := cmd.Flags().GetString("save")

		if dlq && queue != "" {
			_, err := messages.SniffMessages(c, queue, "deadletter", "", maxMsg, save)
			return err
		} else if queue != "" {
			_, err := messages.SniffMessages(c, queue, "queue", "", maxMsg, save)
			return err
		} else if topic != "" && sub != "" {
			_, err := messages.SniffMessages(c, topic, "topic", sub, maxMsg, save)
			return err
		}
		return fmt.Errorf("specify --queue or --topic with --subscription")
	},
}

var dumpCmd = &cobra.Command{
	Use:   "dump",
	Short: "Consume and dump messages (destructive!)",
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := requireConn()
		if err != nil {
			return err
		}
		defer c.Close()

		queue, _ := cmd.Flags().GetString("queue")
		topic, _ := cmd.Flags().GetString("topic")
		sub, _ := cmd.Flags().GetString("subscription")
		maxMsg, _ := cmd.Flags().GetInt("max-messages")
		timeoutSec, _ := cmd.Flags().GetInt("timeout")
		save, _ := cmd.Flags().GetString("save")

		if queue != "" {
			_, err := messages.DumpMessages(c, queue, "queue", "", maxMsg, time.Duration(timeoutSec)*time.Second, save)
			return err
		} else if topic != "" && sub != "" {
			_, err := messages.DumpMessages(c, topic, "topic", sub, maxMsg, time.Duration(timeoutSec)*time.Second, save)
			return err
		}
		return fmt.Errorf("specify --queue or --topic with --subscription")
	},
}

var injectCmd = &cobra.Command{
	Use:   "inject",
	Short: "Inject crafted messages",
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := requireConn()
		if err != nil {
			return err
		}
		defer c.Close()

		queue, _ := cmd.Flags().GetString("queue")
		topic, _ := cmd.Flags().GetString("topic")

		entity, entityType, err := resolveEntity(queue, topic)
		if err != nil {
			return err
		}

		body, _ := cmd.Flags().GetString("body")
		contentType, _ := cmd.Flags().GetString("content-type")
		subject, _ := cmd.Flags().GetString("subject")
		corrID, _ := cmd.Flags().GetString("correlation-id")
		msgID, _ := cmd.Flags().GetString("message-id")
		sessID, _ := cmd.Flags().GetString("session-id")
		propsStr, _ := cmd.Flags().GetString("properties")
		count, _ := cmd.Flags().GetInt("count")

		var props map[string]string
		if propsStr != "" {
			if err := json.Unmarshal([]byte(propsStr), &props); err != nil {
				return fmt.Errorf("parsing properties JSON: %w", err)
			}
		}
		return messages.InjectMessage(c, entity, entityType, body, contentType, subject, corrID, msgID, sessID, props, count)
	},
}

var floodCmd = &cobra.Command{
	Use:   "flood",
	Short: "Flood a queue/topic with messages (DoS test)",
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := requireConn()
		if err != nil {
			return err
		}
		defer c.Close()

		queue, _ := cmd.Flags().GetString("queue")
		topic, _ := cmd.Flags().GetString("topic")

		entity, entityType, err := resolveEntity(queue, topic)
		if err != nil {
			return err
		}

		body, _ := cmd.Flags().GetString("body")
		count, _ := cmd.Flags().GetInt("count")
		return messages.FloodMessages(c, entity, entityType, body, count, 50)
	},
}

var replayCmd = &cobra.Command{
	Use:   "replay",
	Short: "Replay previously captured messages",
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := requireConn()
		if err != nil {
			return err
		}
		defer c.Close()

		sourceFile, _ := cmd.Flags().GetString("file")
		queue, _ := cmd.Flags().GetString("queue")
		topic, _ := cmd.Flags().GetString("topic")

		entity, entityType, err := resolveEntity(queue, topic)
		if err != nil {
			return err
		}
		return messages.ReplayMessages(c, sourceFile, entity, entityType)
	},
}

func init() {
	rootCmd.AddCommand(messagesCmd)
	messagesCmd.AddCommand(sniffCmd, dumpCmd, injectCmd, floodCmd, replayCmd)

	// sniff flags
	sniffCmd.Flags().StringP("queue", "q", "", "Queue name")
	sniffCmd.Flags().StringP("topic", "t", "", "Topic name")
	sniffCmd.Flags().StringP("subscription", "s", "", "Subscription name")
	sniffCmd.Flags().Bool("dlq", false, "Read from dead-letter queue")
	sniffCmd.Flags().IntP("max-messages", "m", 10, "Max messages to peek")
	sniffCmd.Flags().String("save", "", "Save messages to JSON file")

	// dump flags
	dumpCmd.Flags().StringP("queue", "q", "", "Queue name")
	dumpCmd.Flags().StringP("topic", "t", "", "Topic name")
	dumpCmd.Flags().StringP("subscription", "s", "", "Subscription name")
	dumpCmd.Flags().IntP("max-messages", "m", 100, "Max messages")
	dumpCmd.Flags().Int("timeout", 10, "Receive timeout in seconds")
	dumpCmd.Flags().String("save", "", "Save messages to JSON file")

	// inject flags
	injectCmd.Flags().StringP("queue", "q", "", "Queue name")
	injectCmd.Flags().StringP("topic", "t", "", "Topic name")
	injectCmd.Flags().StringP("body", "b", "", "Message body")
	injectCmd.Flags().String("content-type", "", "Content-Type header")
	injectCmd.Flags().String("subject", "", "Message subject")
	injectCmd.Flags().String("correlation-id", "", "Correlation ID")
	injectCmd.Flags().String("message-id", "", "Message ID")
	injectCmd.Flags().String("session-id", "", "Session ID")
	injectCmd.Flags().StringP("properties", "p", "", `Custom properties as JSON`)
	injectCmd.Flags().Int("count", 1, "Number of messages to send")

	// flood flags
	floodCmd.Flags().StringP("queue", "q", "", "Queue name")
	floodCmd.Flags().StringP("topic", "t", "", "Topic name")
	floodCmd.Flags().StringP("body", "b", "FLOOD", "Message body")
	floodCmd.Flags().Int("count", 1000, "Number of messages")

	// replay flags
	replayCmd.Flags().StringP("file", "f", "", "JSON file with captured messages")
	replayCmd.Flags().StringP("queue", "q", "", "Target queue")
	replayCmd.Flags().StringP("topic", "t", "", "Target topic")
	replayCmd.MarkFlagRequired("file")
}
