package cfaccess_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"

	"github.com/nanaios/mcp-cf-access-go/internal/cfaccess"
	"github.com/nanaios/mcp-cf-access-go/internal/cfaccess/cfaccesstest"
)

const aud = "test-aud"

func TestIssuerURL(t *testing.T) {
	for in, want := range map[string]string{
		"myteam.cloudflareaccess.com":          "https://myteam.cloudflareaccess.com",
		"https://myteam.cloudflareaccess.com/": "https://myteam.cloudflareaccess.com",
		" myteam.cloudflareaccess.com ":        "https://myteam.cloudflareaccess.com",
	} {
		got, err := cfaccess.IssuerURL(in)
		if err != nil || got != want {
			t.Errorf("IssuerURL(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "http://x.example.com", "x.example.com/path"} {
		if _, err := cfaccess.IssuerURL(bad); err == nil {
			t.Errorf("IssuerURL(%q) succeeded, want error", bad)
		}
	}
}

func TestVerify(t *testing.T) {
	iss := cfaccesstest.New(t)
	other := cfaccesstest.New(t)
	ctx := context.Background()

	tests := []struct {
		name    string
		allowed []string
		token   func() string
		wantErr error // nil: success; errAny: any error
	}{
		{"valid", nil, func() string {
			return iss.Sign(t, cfaccesstest.Claims{Email: "me@example.com", Subject: "u1", Audience: []string{aud}})
		}, nil},
		{"allowlisted, case-insensitive", []string{"Me@Example.com"}, func() string {
			return iss.Sign(t, cfaccesstest.Claims{Email: "me@example.com", Audience: []string{aud}})
		}, nil},
		{"not allowlisted", []string{"me@example.com"}, func() string {
			return iss.Sign(t, cfaccesstest.Claims{Email: "someone@example.com", Audience: []string{aud}})
		}, cfaccess.ErrNotAllowed},
		{"service token with allowlist", []string{"me@example.com"}, func() string {
			return iss.Sign(t, cfaccesstest.Claims{CommonName: "abc.access", Audience: []string{aud}})
		}, cfaccess.ErrNotAllowed},
		{"wrong audience", nil, func() string {
			return iss.Sign(t, cfaccesstest.Claims{Email: "me@example.com", Audience: []string{"other-app"}})
		}, errAny},
		{"expired", nil, func() string {
			return iss.Sign(t, cfaccesstest.Claims{Email: "me@example.com", Audience: []string{aud}, TTL: -time.Minute})
		}, errAny},
		{"wrong issuer claim", nil, func() string {
			return iss.Sign(t, cfaccesstest.Claims{Email: "me@example.com", Audience: []string{aud}, Issuer: "https://evil.example.com"})
		}, errAny},
		{"signed by another key", nil, func() string {
			return other.Sign(t, cfaccesstest.Claims{Email: "me@example.com", Audience: []string{aud}, Issuer: iss.URL})
		}, errAny},
		{"garbage", nil, func() string { return "not-a-jwt" }, errAny},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, err := cfaccess.NewWithIssuer(iss.URL, aud, tt.allowed, nil)
			if err != nil {
				t.Fatal(err)
			}
			id, err := v.Verify(ctx, tt.token())
			switch {
			case tt.wantErr == nil && err != nil:
				t.Fatalf("Verify: unexpected error %v", err)
			case tt.wantErr == nil && id.Email != "me@example.com":
				t.Fatalf("Verify: email = %q", id.Email)
			case tt.wantErr == errAny && err == nil:
				t.Fatal("Verify succeeded, want error")
			case tt.wantErr != nil && tt.wantErr != errAny && !errors.Is(err, tt.wantErr):
				t.Fatalf("Verify error = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

var errAny = errors.New("any error")

func TestNewRequiresAudience(t *testing.T) {
	if _, err := cfaccess.New(cfaccess.Config{TeamDomain: "x.cloudflareaccess.com"}, nil); err == nil {
		t.Fatal("New without audience succeeded")
	}
}

func TestMiddleware(t *testing.T) {
	iss := cfaccesstest.New(t)
	v, err := cfaccess.NewWithIssuer(iss.URL, aud, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var gotID cfaccess.Identity
	var gotAuth string
	h := v.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotID, _ = cfaccess.IdentityFromTokenInfo(auth.TokenInfoFromContext(r.Context()))
		gotAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusNoContent)
	}))

	serve := func(header string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req.Header.Set("Authorization", "Bearer oauth:opaque-token-from-claude")
		if header != "" {
			req.Header.Set(cfaccess.AssertionHeader, header)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	if rec := serve(""); rec.Code != http.StatusForbidden {
		t.Errorf("no assertion: status %d, want 403", rec.Code)
	}
	if rec := serve("garbage"); rec.Code != http.StatusForbidden {
		t.Errorf("bad assertion: status %d, want 403", rec.Code)
	}
	if rec := serve("garbage"); rec.Header().Get("WWW-Authenticate") != "" {
		t.Error("bad assertion: unexpected WWW-Authenticate header (would start OAuth in Claude)")
	}

	raw := iss.Sign(t, cfaccesstest.Claims{Email: "me@example.com", Subject: "u1", Audience: []string{aud}})
	rec := serve(raw)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("valid assertion: status %d (%s), want 204", rec.Code, rec.Body)
	}
	if gotID.Email != "me@example.com" || gotID.Subject != "u1" {
		t.Errorf("identity = %+v", gotID)
	}
	if gotAuth != "Bearer "+raw {
		t.Errorf("Authorization header was not replaced with the verified assertion")
	}
}
