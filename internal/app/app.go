// Package app wires the MCP server, the HTTP routes and authentication.
package app

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/nanaios/mcp-cf-access-go/internal/tools"
)

// Name is the server name reported to MCP clients.
const Name = "mcp-cf-access-go"

// Options configures NewHandler.
type Options struct {
	// Version is reported to MCP clients.
	Version string
	// Auth wraps the MCP endpoint. Nil means no authentication, which is
	// only meant for local development.
	Auth func(http.Handler) http.Handler
	// Logger receives request and SDK logs. Nil uses slog.Default().
	Logger *slog.Logger
}

// NewHandler returns the HTTP handler for the whole server:
//
//	POST/GET/DELETE /mcp  MCP Streamable HTTP endpoint (behind Auth)
//	GET /healthz          liveness check
func NewHandler(opts Options) http.Handler {
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	server := mcp.NewServer(&mcp.Implementation{Name: Name, Version: opts.Version}, &mcp.ServerOptions{
		Instructions: "Personal MCP server. Use whoami to check which account is signed in.",
		Logger:       logger,
	})
	tools.Register(server)

	mcpHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{
		SessionTimeout: 30 * time.Minute,
		Logger:         logger,
		// cloudflared on the same host connects over 127.0.0.1 but keeps the
		// public Host header (mcp.example.com), which the SDK's DNS-rebinding
		// protection would reject. With Access in front, every request must
		// carry a valid Access JWT, which a rebinding attacker cannot forge.
		// Without auth (local development) the protection stays on.
		DisableLocalhostProtection: opts.Auth != nil,
	})

	var protected http.Handler = mcpHandler
	if opts.Auth != nil {
		protected = opts.Auth(mcpHandler)
	}

	mux := http.NewServeMux()
	mux.Handle("/mcp", protected)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	return logRequests(logger, mux)
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

// Flush keeps SSE streaming working through the wrapper.
func (r *statusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

func logRequests(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		logger.Info("http",
			"method", r.Method,
			"path", r.URL.Path,
			"status", rec.status,
			"duration", time.Since(start).Round(time.Millisecond),
		)
	})
}
