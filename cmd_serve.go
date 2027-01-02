package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/kuldeep-poonia/mcpscan/internal/fleet"
)

func runServeSubcommand(args []string) {
	serveCmd := flag.NewFlagSet("serve", flag.ExitOnError)
	listenAddr := serveCmd.String("listen", "127.0.0.1:8443", "Listen address for the Fleet Control Plane (host:port)")
	dbPath := serveCmd.String("db", "mcpscan-fleet.db", "SQLite database path for fleet telemetry")
	apiKey := serveCmd.String("api-key", "", "API key required for /api/v1/ingest and /api/v1/fleet (defaults to MCPSCAN_API_KEY env)")
	webhookURL := serveCmd.String("webhook-url", "", "Optional Slack/Teams/Webhook URL for AT_RISK posture alerts (defaults to MCPSCAN_WEBHOOK_URL env)")

	serveCmd.Usage = func() {
		fmt.Fprintf(os.Stderr, "MCPScan %s — Self-Hosted Fleet Control Plane & Compliance Dashboard\n\n", Version)
		fmt.Fprintf(os.Stderr, "Usage:\n")
		fmt.Fprintf(os.Stderr, "  mcpscan serve [--listen 127.0.0.1:8443] [--db mcpscan-fleet.db] [--api-key <key>] [--webhook-url <url>]\n\n")
		fmt.Fprintf(os.Stderr, "Endpoints:\n")
		fmt.Fprintf(os.Stderr, "  GET  /               Executive Fleet Security Dashboard (HTML)\n")
		fmt.Fprintf(os.Stderr, "  GET  /compliance     SOC2 / ISO-27001 / NIST AI RMF Compliance Report (HTML)\n")
		fmt.Fprintf(os.Stderr, "  GET  /api/v1/fleet   Fleet posture JSON API\n")
		fmt.Fprintf(os.Stderr, "  POST /api/v1/ingest  Ingest opt-in scan reports from endpoints\n")
		fmt.Fprintf(os.Stderr, "  GET  /healthz        Health check endpoint\n\n")
		fmt.Fprintf(os.Stderr, "Flags:\n")
		serveCmd.PrintDefaults()
	}

	if err := serveCmd.Parse(args); err != nil {
		os.Exit(1)
	}

	resolvedKey := strings.TrimSpace(*apiKey)
	if resolvedKey == "" {
		resolvedKey = strings.TrimSpace(os.Getenv("MCPSCAN_API_KEY"))
	}
	resolvedWebhook := strings.TrimSpace(*webhookURL)
	if resolvedWebhook == "" {
		resolvedWebhook = strings.TrimSpace(os.Getenv("MCPSCAN_WEBHOOK_URL"))
	}

	if resolvedKey == "" && !strings.HasPrefix(*listenAddr, "127.0.0.1:") && !strings.HasPrefix(*listenAddr, "localhost:") {
		fmt.Fprintf(os.Stderr, "[WARNING] Starting Fleet Control Plane on %s without --api-key (or MCPSCAN_API_KEY). Set an API key before exposing beyond loopback.\n", *listenAddr)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	store, err := fleet.OpenStore(*dbPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Fleet database initialization error: %v\n", err)
		os.Exit(1)
	}
	defer store.Close()

	handler := fleet.NewServer(store, fleet.Config{
		APIKey:     resolvedKey,
		WebhookURL: resolvedWebhook,
		Version:    Version,
	})

	srv := &http.Server{
		Addr:              *listenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		fmt.Fprintf(os.Stderr, "[+] MCPScan Fleet Control Plane %s listening on http://%s\n", Version, *listenAddr)
		fmt.Fprintf(os.Stderr, "[+] Dashboard: http://%s/  |  Compliance: http://%s/compliance\n", *listenAddr, *listenAddr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		fmt.Fprintf(os.Stderr, "\n[+] Shutting down Fleet Control Plane...\n")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			fmt.Fprintf(os.Stderr, "Shutdown error: %v\n", err)
			os.Exit(1)
		}
	case err := <-errCh:
		if err != nil {
			fmt.Fprintf(os.Stderr, "Fleet server error: %v\n", err)
			os.Exit(1)
		}
	}
}
