// Command server runs the MCP server.
//
// Configuration comes from environment variables; see README.md.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata" // time zones for server_time, even in distroless images

	"github.com/nanaios/mcp-cf-access-go/internal/app"
	"github.com/nanaios/mcp-cf-access-go/internal/cfaccess"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: logLevel()}))
	slog.SetDefault(logger)
	if err := run(logger); err != nil {
		logger.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	addr := envOr("LISTEN_ADDR", "127.0.0.1:8000")
	skipAuth := envBool("INSECURE_SKIP_AUTH")

	opts := app.Options{Version: version, Logger: logger}
	if skipAuth {
		if !isLoopback(addr) {
			return fmt.Errorf("INSECURE_SKIP_AUTH is only allowed when LISTEN_ADDR is a loopback address, got %q", addr)
		}
		logger.Warn("authentication is DISABLED (INSECURE_SKIP_AUTH). Do not expose this server.")
	} else {
		v, err := cfaccess.New(cfaccess.Config{
			TeamDomain:    os.Getenv("CF_ACCESS_TEAM_DOMAIN"),
			Audience:      os.Getenv("CF_ACCESS_AUD"),
			AllowedEmails: splitList(os.Getenv("ALLOWED_EMAILS")),
		}, logger)
		if err != nil {
			return fmt.Errorf("%w (set CF_ACCESS_TEAM_DOMAIN and CF_ACCESS_AUD, or INSECURE_SKIP_AUTH=true for local development)", err)
		}
		opts.Auth = v.Middleware
	}

	srv := &http.Server{
		Addr:              addr,
		Handler:           app.NewHandler(opts),
		ReadHeaderTimeout: 10 * time.Second,
		// No WriteTimeout: MCP responses may be long-lived SSE streams.
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errc := make(chan error, 1)
	go func() {
		logger.Info("listening", "addr", addr, "version", version, "auth", !skipAuth)
		errc <- srv.ListenAndServe()
	}()

	select {
	case err := <-errc:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		logger.Info("shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	}
}

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envBool(key string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func splitList(s string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		if f != "" {
			out = append(out, f)
		}
	}
	return out
}

func isLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func logLevel() slog.Level {
	var l slog.Level
	if err := l.UnmarshalText([]byte(envOr("LOG_LEVEL", "info"))); err != nil {
		return slog.LevelInfo
	}
	return l
}
