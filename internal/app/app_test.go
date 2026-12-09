package app_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/nanaios/mcp-cf-access-go/internal/app"
	"github.com/nanaios/mcp-cf-access-go/internal/cfaccess"
	"github.com/nanaios/mcp-cf-access-go/internal/cfaccess/cfaccesstest"
)

// headerTransport adds a header to every request, like Cloudflare Access does
// on its way to the origin.
type headerTransport struct {
	key, value string
}

func (h headerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set(h.key, h.value)
	return http.DefaultTransport.RoundTrip(r)
}

func connect(t *testing.T, url string, hc *http.Client) *mcp.ClientSession {
	t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "0"}, nil)
	cs, err := client.Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint: url + "/mcp", HTTPClient: hc, MaxRetries: -1,
	}, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func TestEndToEndWithAccess(t *testing.T) {
	iss := cfaccesstest.New(t)
	v, err := cfaccess.NewWithIssuer(iss.URL, "test-aud", []string{"me@example.com"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(app.NewHandler(app.Options{Version: "test", Auth: v.Middleware}))
	t.Cleanup(srv.Close)

	raw := iss.Sign(t, cfaccesstest.Claims{Email: "me@example.com", Subject: "u1", Audience: []string{"test-aud"}})
	hc := &http.Client{Transport: headerTransport{cfaccess.AssertionHeader, raw}}
	cs := connect(t, srv.URL, hc)

	tools, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range tools.Tools {
		names = append(names, tool.Name)
	}
	if got := strings.Join(names, ","); !strings.Contains(got, "whoami") || !strings.Contains(got, "server_time") {
		t.Errorf("tools = %s", got)
	}

	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "whoami"})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(res.StructuredContent)
	var out struct {
		Authenticated bool   `json:"authenticated"`
		Email         string `json:"email"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if !out.Authenticated || out.Email != "me@example.com" {
		t.Errorf("whoami = %s", b)
	}

	res, err = cs.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "server_time", Arguments: map[string]any{"time_zone": "Asia/Tokyo"},
	})
	if err != nil || res.IsError {
		t.Fatalf("server_time: %v %+v", err, res)
	}
}

func TestRejectsRequestsThatBypassAccess(t *testing.T) {
	iss := cfaccesstest.New(t)
	v, err := cfaccess.NewWithIssuer(iss.URL, "test-aud", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(app.NewHandler(app.Options{Auth: v.Middleware}))
	t.Cleanup(srv.Close)

	body := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"x","version":"0"}}}`
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}

	health, err := http.Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	health.Body.Close()
	if health.StatusCode != http.StatusOK {
		t.Fatalf("healthz status = %d", health.StatusCode)
	}
}

func TestNoAuthMode(t *testing.T) {
	srv := httptest.NewServer(app.NewHandler(app.Options{Version: "test"}))
	t.Cleanup(srv.Close)
	cs := connect(t, srv.URL, nil)
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "whoami"})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(res.StructuredContent)
	if !strings.Contains(string(b), `"authenticated":false`) {
		t.Errorf("whoami without auth = %s", b)
	}
}
