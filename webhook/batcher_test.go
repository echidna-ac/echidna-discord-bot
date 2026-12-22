package webhook

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestBatcherSkipsEmptyAndGroupsByPlayer(t *testing.T) {
	var mu sync.Mutex
	received := map[string][]string{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p discordPayload
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			t.Fatalf("decode error: %v", err)
		}
		mu.Lock()
		received[r.URL.Path] = append(received[r.URL.Path], p.Content)
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	b := NewBatcher(Config{
		LogsURL:        srv.URL + "/logs",
		ConnectionsURL: srv.URL + "/connections",
		FailedURL:      srv.URL + "/failed",
		BatchInterval:  30 * time.Second,
	}, srv.Client())

	b.Flush()
	mu.Lock()
	if len(received) != 0 {
		t.Fatalf("expected no requests on empty flush, got %v", received)
	}
	mu.Unlock()

	b.Enqueue(ChannelLogs, "PlayerA (xuid=1)", "flag1")
	b.Enqueue(ChannelLogs, "PlayerB (xuid=2)", "flag2")
	b.Enqueue(ChannelConnections, "PlayerA (xuid=1)", "CONNECTED")
	b.Flush()

	mu.Lock()
	defer mu.Unlock()
	if len(received["/failed"]) != 0 {
		t.Fatalf("expected no requests on empty failed channel, got %v", received["/failed"])
	}
	if len(received["/logs"]) != 1 {
		t.Fatalf("expected 1 logs message, got %d", len(received["/logs"]))
	}
	if !strings.Contains(received["/logs"][0], "PlayerA (xuid=1)") || !strings.Contains(received["/logs"][0], "PlayerB (xuid=2)") {
		t.Fatalf("expected both players in logs batch: %s", received["/logs"][0])
	}
	if len(received["/connections"]) != 1 || !strings.Contains(received["/connections"][0], "CONNECTED") {
		t.Fatalf("expected connections message, got %v", received["/connections"])
	}
}
