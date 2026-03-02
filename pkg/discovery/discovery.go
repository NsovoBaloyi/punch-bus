package discovery

import (
	"context"
	"fmt"
	"os"

	conn "github.com/NsovoBaloyi/punch-bus/pkg/connection"
	"github.com/fatih/color"
	"github.com/projectdiscovery/gologger"
	"github.com/rodaine/table"
)

// AuthRule holds an authorization rule.
type AuthRule struct {
	KeyName    string
	Rights     []string
	PrimaryKey string
}

// QueueInfo holds discovered queue metadata.
type QueueInfo struct {
	Name                   string
	Status                 string
	MaxSizeMB              int32
	LockDuration           string
	RequiresSession        bool
	DeadLetteringOnExpiry  bool
	RequiresDupDetection   bool
	EnablePartitioning     bool
	MaxDeliveryCount       int32
	ActiveMessageCount     int64
	DeadLetterMessageCount int64
	ScheduledMessageCount  int64
	TotalMessageCount      int64
	SizeInBytes            int64
	AuthRules              []AuthRule
}

// TopicInfo holds discovered topic metadata.
type TopicInfo struct {
	Name                 string
	Status               string
	MaxSizeMB            int32
	RequiresDupDetection bool
	EnablePartitioning   bool
	SupportOrdering      bool
	SubscriptionCount    int32
	ScheduledMsgCount    int64
	SizeInBytes          int64
	Subscriptions        []SubscriptionInfo
	AuthRules            []AuthRule
}

// SubscriptionInfo holds subscription metadata.
type SubscriptionInfo struct {
	Name               string
	Status             string
	LockDuration       string
	RequiresSession    bool
	MaxDeliveryCount   int32
	DeadLetterOnExpiry bool
	ActiveMessageCount int64
	DeadLetterMsgCount int64
	TotalMessageCount  int64
}

func EnumerateQueues(c *conn.SBConnection) ([]QueueInfo, error) {

	ac, err := c.GetAdminClient()
	if err != nil {
		return nil, err
	}

	ctx := context.Background()

	gologger.Verbose().Msgf("Paging through service bus queues...")
	var queues []QueueInfo

	pager := ac.NewListQueuesPager(nil)
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("listing queues: %w", err) //err
		}

		for _, qp := range page.Queues {
			gologger.Verbose().Msgf("Discovered queue: %s", qp.QueueName)
			rp, err := ac.GetQueueRuntimeProperties(ctx, qp.QueueName, nil)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Warning: could not get runtime props for %s: %v\n", qp.QueueName, err)
				continue
			}

			qi := QueueInfo{
				Name:                   qp.QueueName,
				Status:                 string(*qp.Status),
				MaxDeliveryCount:       *qp.MaxDeliveryCount,
				RequiresSession:        *qp.RequiresSession,
				DeadLetteringOnExpiry:  *qp.DeadLetteringOnMessageExpiration,
				RequiresDupDetection:   *qp.RequiresDuplicateDetection,
				EnablePartitioning:     *qp.EnablePartitioning,
				ActiveMessageCount:     int64(rp.ActiveMessageCount),
				DeadLetterMessageCount: int64(rp.DeadLetterMessageCount),
				ScheduledMessageCount:  int64(rp.ScheduledMessageCount),
				TotalMessageCount:      int64(rp.TotalMessageCount),
				SizeInBytes:            rp.SizeInBytes,
			}
			if qp.LockDuration != nil {
				qi.LockDuration = *qp.LockDuration
			}
			if qp.MaxSizeInMegabytes != nil {
				qi.MaxSizeMB = *qp.MaxSizeInMegabytes
			}
			if qp.AuthorizationRules != nil {
				for _, r := range qp.AuthorizationRules {
					ar := AuthRule{KeyName: *r.KeyName}
					for _, right := range r.AccessRights {
						ar.Rights = append(ar.Rights, string(right))
					}
					if r.PrimaryKey != nil {
						ar.PrimaryKey = *r.PrimaryKey
					}
					qi.AuthRules = append(qi.AuthRules, ar)
				}
			}
			queues = append(queues, qi)
		}
	}

	return queues, nil
}

// EnumerateTopics lists all topics in the namespace.
func EnumerateTopics(c *conn.SBConnection) ([]TopicInfo, error) {
	ac, err := c.GetAdminClient()
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	gologger.Verbose().Msgf("Paging through service bus topics...")
	var topics []TopicInfo

	pager := ac.NewListTopicsPager(nil)
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("listing topics: %w", err)
		}
		for _, tp := range page.Topics {
			gologger.Verbose().Msgf("Discovered topic: %s", tp.TopicName)
			rp, err := ac.GetTopicRuntimeProperties(ctx, tp.TopicName, nil)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Warning: could not get runtime props for topic %s: %v\n", tp.TopicName, err)
				continue
			}

			ti := TopicInfo{
				Name:                 tp.TopicName,
				Status:               string(*tp.Status),
				RequiresDupDetection: *tp.RequiresDuplicateDetection,
				EnablePartitioning:   *tp.EnablePartitioning,
				SupportOrdering:      *tp.SupportOrdering,
				SubscriptionCount:    rp.SubscriptionCount,
				ScheduledMsgCount:    int64(rp.ScheduledMessageCount),
				SizeInBytes:          rp.SizeInBytes,
			}
			if tp.MaxSizeInMegabytes != nil {
				ti.MaxSizeMB = *tp.MaxSizeInMegabytes
			}

			// Enumerate subscriptions
			subs, _ := ListSubscriptions(c, tp.TopicName)
			ti.Subscriptions = subs

			if tp.AuthorizationRules != nil {
				for _, r := range tp.AuthorizationRules {
					ar := AuthRule{KeyName: *r.KeyName}
					for _, right := range r.AccessRights {
						ar.Rights = append(ar.Rights, string(right))
					}
					if r.PrimaryKey != nil {
						ar.PrimaryKey = *r.PrimaryKey
					}
					ti.AuthRules = append(ti.AuthRules, ar)
				}
			}
			topics = append(topics, ti)
		}
	}
	return topics, nil
}

// ListSubscriptions lists subscriptions for a topic.
func ListSubscriptions(c *conn.SBConnection, topicName string) ([]SubscriptionInfo, error) {
	ac, err := c.GetAdminClient()
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	gologger.Verbose().Msgf("Paging through subscriptions for topic: %s...", topicName)
	var subs []SubscriptionInfo

	pager := ac.NewListSubscriptionsPager(topicName, nil)
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("listing subscriptions for %s: %w", topicName, err)
		}
		for _, sp := range page.Subscriptions {
			gologger.Verbose().Msgf("Discovered subscription: %s (Topic: %s)", sp.SubscriptionName, topicName)
			rp, err := ac.GetSubscriptionRuntimeProperties(ctx, topicName, sp.SubscriptionName, nil)
			if err != nil {
				continue
			}
			si := SubscriptionInfo{
				Name:               sp.SubscriptionName,
				Status:             string(*sp.Status),
				RequiresSession:    *sp.RequiresSession,
				MaxDeliveryCount:   *sp.MaxDeliveryCount,
				DeadLetterOnExpiry: *sp.DeadLetteringOnMessageExpiration,
				ActiveMessageCount: int64(rp.ActiveMessageCount),
				DeadLetterMsgCount: int64(rp.DeadLetterMessageCount),
				TotalMessageCount:  int64(rp.TotalMessageCount),
			}
			if sp.LockDuration != nil {
				si.LockDuration = *sp.LockDuration
			}
			subs = append(subs, si)
		}
	}
	return subs, nil
}

// PrintQueueTable prints a formatted table of queues.
func PrintQueueTable(queues []QueueInfo) {
	headerFmt := color.New(color.FgCyan, color.Bold).SprintfFunc()
	tbl := table.New("Name", "Status", "Active", "DLQ", "Size", "Session", "Partitioned", "MaxDlvr", "SAS")
	tbl.WithHeaderFormatter(headerFmt)

	for _, q := range queues {
		tbl.AddRow(
			q.Name, q.Status,
			q.ActiveMessageCount, q.DeadLetterMessageCount,
			q.SizeInBytes,
			q.RequiresSession, q.EnablePartitioning,
			q.MaxDeliveryCount, len(q.AuthRules),
		)
	}
	fmt.Println()
	color.New(color.FgWhite, color.Bold).Println("═══ Queues ═══")
	tbl.Print()
	fmt.Println()
}

// PrintTopicTable prints a formatted table of topics.
func PrintTopicTable(topics []TopicInfo) {
	headerFmt := color.New(color.FgCyan, color.Bold).SprintfFunc()
	tbl := table.New("Name", "Status", "Subs", "Size", "Partitioned", "SAS")
	tbl.WithHeaderFormatter(headerFmt)

	for _, t := range topics {
		tbl.AddRow(
			t.Name, t.Status,
			t.SubscriptionCount, t.SizeInBytes,
			t.EnablePartitioning, len(t.AuthRules),
		)
	}
	fmt.Println()
	color.New(color.FgWhite, color.Bold).Println("═══ Topics ═══")
	tbl.Print()

	// Print subscriptions per topic
	for _, t := range topics {
		if len(t.Subscriptions) > 0 {
			fmt.Println()
			color.New(color.FgGreen, color.Bold).Printf("  Subscriptions for '%s'\n", t.Name)
			stbl := table.New("  Subscription", "Status", "Active", "DLQ", "Session")
			stbl.WithHeaderFormatter(headerFmt)
			for _, s := range t.Subscriptions {
				stbl.AddRow("  "+s.Name, s.Status, s.ActiveMessageCount, s.DeadLetterMsgCount, s.RequiresSession)
			}
			stbl.Print()
		}
	}
	fmt.Println()
}
