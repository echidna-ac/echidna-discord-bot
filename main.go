package main

import (
	"bufio"
	"log"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/echidna-ac/echidna-discord-bot/protocol"
	"github.com/echidna-ac/echidna-discord-bot/server"
	"github.com/echidna-ac/echidna-discord-bot/webhook"
)

func loadDotEnv(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])
		if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
			val = val[1 : len(val)-1]
		}
		if _, exists := os.LookupEnv(key); !exists {
			_ = os.Setenv(key, val)
		}
	}
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func batchIntervalFromEnv() time.Duration {
	raw := strings.TrimSpace(os.Getenv("ECHIDNA_BATCH_SECONDS"))
	if raw == "" {
		return time.Duration(protocol.DefaultBatchSeconds) * time.Second
	}
	sec, err := strconv.Atoi(raw)
	if err != nil || sec <= 0 {
		return time.Duration(protocol.DefaultBatchSeconds) * time.Second
	}
	return time.Duration(sec) * time.Second
}

func main() {
	loadDotEnv(protocol.DefaultEnvPath)

	bindAddr := envOrDefault("ECHIDNA_BIND_ADDR", protocol.DefaultBindAddr)
	batchCfg := webhook.Config{
		LogsURL:        strings.TrimSpace(os.Getenv("DISCORD_WEBHOOK_LOGS")),
		ConnectionsURL: strings.TrimSpace(os.Getenv("DISCORD_WEBHOOK_CONNECTIONS")),
		FailedURL:      strings.TrimSpace(os.Getenv("DISCORD_WEBHOOK_FAILED")),
		BatchInterval:  batchIntervalFromEnv(),
	}

	if batchCfg.LogsURL == "" && batchCfg.ConnectionsURL == "" && batchCfg.FailedURL == "" {
		log.Fatal("[BOT] no Discord webhook URLs configured in .env")
	}

	batcher := webhook.NewBatcher(batchCfg, nil)
	batcher.Start()
	defer batcher.Stop()

	srv, err := server.NewBotServer(bindAddr, batcher)
	if err != nil {
		log.Fatalf("[BOT] listen failed on %s: %v", bindAddr, err)
	}
	defer srv.Close()

	log.Printf("[BOT] Echidna Discord Bot listening on UDP %s (batch=%s)", srv.Addr(), batchCfg.BatchInterval)
	go srv.Run()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	log.Println("[BOT] shutting down, flushing pending batches")
}
