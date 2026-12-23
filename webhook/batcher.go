package webhook

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

type Channel uint8

const (
	ChannelLogs Channel = iota
	ChannelConnections
	ChannelFailed
)

const (
	MaxDiscordContentLen = 1900
	HTTPRequestTimeout   = 10 * time.Second
)

type Config struct {
	LogsURL        string
	ConnectionsURL string
	FailedURL      string
	BatchInterval  time.Duration
}

type discordPayload struct {
	Content string `json:"content"`
}

type queuedLine struct {
	Time  string
	Text  string
	Count int
}

type Batcher struct {
	cfg    Config
	client *http.Client
	mu     sync.Mutex
	queues map[Channel]map[string][]queuedLine
	quit   chan struct{}
	wg     sync.WaitGroup
}

func NewBatcher(cfg Config, httpClient *http.Client) *Batcher {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: HTTPRequestTimeout}
	}
	return &Batcher{
		cfg:    cfg,
		client: httpClient,
		queues: map[Channel]map[string][]queuedLine{
			ChannelLogs:        make(map[string][]queuedLine),
			ChannelConnections: make(map[string][]queuedLine),
			ChannelFailed:      make(map[string][]queuedLine),
		},
		quit: make(chan struct{}),
	}
}

func (b *Batcher) Start() {
	b.wg.Add(1)
	go b.loop()
}

func (b *Batcher) Stop() {
	close(b.quit)
	b.wg.Wait()
	b.Flush()
}

func (b *Batcher) Enqueue(ch Channel, player string, line string) {
	if player == "" {
		player = "Unknown"
	}
	ts := time.Now().UTC().Format("15:04:05")

	b.mu.Lock()
	defer b.mu.Unlock()
	byPlayer := b.queues[ch]
	lines := byPlayer[player]
	if n := len(lines); n > 0 && lines[n-1].Text == line {
		lines[n-1].Count++
		byPlayer[player] = lines
		return
	}
	byPlayer[player] = append(lines, queuedLine{Time: ts, Text: line, Count: 1})
}

func (b *Batcher) loop() {
	defer b.wg.Done()
	ticker := time.NewTicker(b.cfg.BatchInterval)
	defer ticker.Stop()

	for {
		select {
		case <-b.quit:
			return
		case <-ticker.C:
			b.Flush()
		}
	}
}

func (b *Batcher) Flush() {
	b.mu.Lock()
	snapshot := make(map[Channel]map[string][]queuedLine, len(b.queues))
	for ch, byPlayer := range b.queues {
		if len(byPlayer) == 0 {
			continue
		}
		snapshot[ch] = byPlayer
		b.queues[ch] = make(map[string][]queuedLine)
	}
	b.mu.Unlock()

	for ch, byPlayer := range snapshot {
		url := b.webhookURL(ch)
		if url == "" {
			continue
		}
		chunks := formatChannelMessages(ch, byPlayer)
		for _, msg := range chunks {
			if err := b.postWebhook(url, msg); err != nil {
				log.Printf("[WEBHOOK] failed to send channel=%s err=%v", channelTitle(ch), err)
			}
		}
	}
}

func (b *Batcher) webhookURL(ch Channel) string {
	switch ch {
	case ChannelLogs:
		return b.cfg.LogsURL
	case ChannelConnections:
		return b.cfg.ConnectionsURL
	case ChannelFailed:
		return b.cfg.FailedURL
	default:
		return ""
	}
}

func channelTitle(ch Channel) string {
	switch ch {
	case ChannelLogs:
		return "Echidna Logs"
	case ChannelConnections:
		return "Echidna Connections"
	case ChannelFailed:
		return "Echidna Failed"
	default:
		return "Echidna"
	}
}

func formatChannelMessages(ch Channel, byPlayer map[string][]queuedLine) []string {
	players := make([]string, 0, len(byPlayer))
	for p := range byPlayer {
		players = append(players, p)
	}
	sort.Strings(players)

	var sections []string
	for _, player := range players {
		lines := byPlayer[player]
		if len(lines) == 0 {
			continue
		}
		var sb strings.Builder
		sb.WriteString("**")
		sb.WriteString(player)
		sb.WriteString("**\n```\n")
		for _, l := range lines {
			entry := fmt.Sprintf("[%s] %s", l.Time, l.Text)
			if l.Count > 1 {
				entry += fmt.Sprintf(" x%d", l.Count)
			}
			entry += "\n"
			if sb.Len()+len(entry)+4 > MaxDiscordContentLen {
				sb.WriteString("```")
				sections = append(sections, sb.String())
				sb.Reset()
				sb.WriteString("**")
				sb.WriteString(player)
				sb.WriteString(" (cont.)**\n```\n")
			}
			sb.WriteString(entry)
		}
		sb.WriteString("```")
		sections = append(sections, sb.String())
	}

	if len(sections) == 0 {
		return nil
	}

	header := fmt.Sprintf("__**%s**__\n", channelTitle(ch))
	var messages []string
	var cur strings.Builder
	cur.WriteString(header)

	for _, sec := range sections {
		if cur.Len()+len(sec)+1 > MaxDiscordContentLen {
			if cur.Len() > len(header) {
				messages = append(messages, strings.TrimSpace(cur.String()))
				cur.Reset()
				cur.WriteString(header)
			}
			if len(sec) > MaxDiscordContentLen {
				messages = append(messages, sec)
				continue
			}
		}
		cur.WriteString(sec)
		cur.WriteString("\n")
	}

	if cur.Len() > len(header) {
		messages = append(messages, strings.TrimSpace(cur.String()))
	}
	return messages
}

func (b *Batcher) postWebhook(url string, content string) error {
	body, err := json.Marshal(discordPayload{Content: content})
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := b.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("discord returned status %d", resp.StatusCode)
	}
	return nil
}
