// Package tools holds the MCP tools this server exposes. Add your own here.
package tools

import (
	"context"
	"fmt"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/nanaios/mcp-cf-access-go/internal/cfaccess"
)

// Register adds every tool to the server.
func Register(s *mcp.Server) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "whoami",
		Title:       "Who am I",
		Description: "Returns the identity that signed in through Cloudflare Access for this connection.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, whoami)

	mcp.AddTool(s, &mcp.Tool{
		Name:        "server_time",
		Title:       "Server time",
		Description: "Returns the current time on the server, optionally in a given IANA time zone.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, serverTime)
}

// WhoAmIOutput is the result of the whoami tool.
type WhoAmIOutput struct {
	Authenticated bool   `json:"authenticated" jsonschema:"whether the request carried a verified Cloudflare Access identity"`
	Email         string `json:"email,omitempty" jsonschema:"email of the signed-in user"`
	Subject       string `json:"subject,omitempty" jsonschema:"Access user ID"`
	ServiceToken  string `json:"service_token,omitempty" jsonschema:"service token client ID, when a service token was used"`
}

func whoami(_ context.Context, req *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, WhoAmIOutput, error) {
	if req.Extra == nil {
		return nil, WhoAmIOutput{}, nil
	}
	id, ok := cfaccess.IdentityFromTokenInfo(req.Extra.TokenInfo)
	if !ok {
		return nil, WhoAmIOutput{}, nil
	}
	return nil, WhoAmIOutput{
		Authenticated: true,
		Email:         id.Email,
		Subject:       id.Subject,
		ServiceToken:  id.CommonName,
	}, nil
}

// ServerTimeInput is the input of the server_time tool.
type ServerTimeInput struct {
	TimeZone string `json:"time_zone,omitempty" jsonschema:"IANA time zone such as Asia/Tokyo; defaults to the server's local zone"`
}

// ServerTimeOutput is the result of the server_time tool.
type ServerTimeOutput struct {
	Time     string `json:"time" jsonschema:"current time in RFC 3339 format"`
	TimeZone string `json:"time_zone" jsonschema:"time zone used"`
}

func serverTime(_ context.Context, _ *mcp.CallToolRequest, in ServerTimeInput) (*mcp.CallToolResult, ServerTimeOutput, error) {
	loc := time.Local
	if in.TimeZone != "" {
		l, err := time.LoadLocation(in.TimeZone)
		if err != nil {
			// Returned as a tool error (isError: true) that Claude can read.
			return nil, ServerTimeOutput{}, fmt.Errorf("unknown time zone %q", in.TimeZone)
		}
		loc = l
	}
	now := time.Now().In(loc)
	return nil, ServerTimeOutput{Time: now.Format(time.RFC3339), TimeZone: loc.String()}, nil
}
