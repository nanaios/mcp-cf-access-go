// Package cfaccess verifies the Cloudflare Access JWT that Access attaches to
// every request it lets through to the origin, and exposes the signed-in
// identity to MCP tool handlers.
//
// With Access "Managed OAuth" turned on, Cloudflare Access is the OAuth
// authorization server that Claude talks to. The MCP server itself never sees
// the OAuth flow: it only has to check that each request carries a valid
// Cf-Access-Jwt-Assertion header for its Access application.
package cfaccess

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/modelcontextprotocol/go-sdk/auth"
)

// AssertionHeader is the header Cloudflare Access uses to forward its signed
// JWT to the origin.
const AssertionHeader = "Cf-Access-Jwt-Assertion"

// tokenInfoKey is the key under which the verified Identity is stored in
// auth.TokenInfo.Extra, so tool handlers can read it from the request.
const tokenInfoKey = "cf_access_identity"

// ErrNotAllowed is returned when the token is valid but its email is not in
// the configured allowlist.
var ErrNotAllowed = errors.New("cfaccess: identity is not in ALLOWED_EMAILS")

// Config configures a Verifier.
type Config struct {
	// TeamDomain is your Zero Trust team domain, such as
	// "myteam.cloudflareaccess.com". A leading "https://" is accepted.
	TeamDomain string
	// Audience is the Application Audience (AUD) tag of the Access application.
	Audience string
	// AllowedEmails optionally restricts access to these emails, on top of
	// the Access policy. Matching is case-insensitive. Empty means any
	// identity that Access let through is accepted.
	AllowedEmails []string
}

// Identity is the signed-in user (or service token) behind a request.
type Identity struct {
	Email      string    `json:"email,omitempty"`
	Subject    string    `json:"sub,omitempty"`
	CommonName string    `json:"common_name,omitempty"` // set for service tokens
	Expiry     time.Time `json:"exp"`
}

// UserID returns a stable identifier for the identity.
func (id Identity) UserID() string {
	switch {
	case id.Subject != "":
		return id.Subject
	case id.Email != "":
		return id.Email
	default:
		return id.CommonName
	}
}

// Verifier checks Cloudflare Access JWTs.
type Verifier struct {
	verifier *oidc.IDTokenVerifier
	allowed  map[string]struct{}
	logger   *slog.Logger
}

// IssuerURL returns the issuer URL for a team domain.
func IssuerURL(teamDomain string) (string, error) {
	d := strings.TrimSpace(teamDomain)
	d = strings.TrimPrefix(d, "https://")
	d = strings.TrimSuffix(d, "/")
	if d == "" || strings.ContainsAny(d, "/:? ") {
		return "", fmt.Errorf("cfaccess: invalid team domain %q (want e.g. myteam.cloudflareaccess.com)", teamDomain)
	}
	return "https://" + d, nil
}

// New returns a Verifier for the given configuration. Signing keys are
// fetched lazily from <issuer>/cdn-cgi/access/certs and cached.
func New(cfg Config, logger *slog.Logger) (*Verifier, error) {
	issuer, err := IssuerURL(cfg.TeamDomain)
	if err != nil {
		return nil, err
	}
	return NewWithIssuer(issuer, cfg.Audience, cfg.AllowedEmails, logger)
}

// NewWithIssuer is like New but takes the issuer URL directly. It is mainly
// useful for tests.
func NewWithIssuer(issuer, audience string, allowedEmails []string, logger *slog.Logger) (*Verifier, error) {
	if strings.TrimSpace(audience) == "" {
		return nil, errors.New("cfaccess: audience (AUD tag) is required")
	}
	if logger == nil {
		logger = slog.Default()
	}
	// The key set outlives any single request, so it gets a background context.
	keySet := oidc.NewRemoteKeySet(context.Background(), issuer+"/cdn-cgi/access/certs")
	v := &Verifier{
		verifier: oidc.NewVerifier(issuer, keySet, &oidc.Config{ClientID: audience}),
		logger:   logger,
	}
	for _, e := range allowedEmails {
		if e = strings.ToLower(strings.TrimSpace(e)); e != "" {
			if v.allowed == nil {
				v.allowed = make(map[string]struct{})
			}
			v.allowed[e] = struct{}{}
		}
	}
	return v, nil
}

// Verify checks the signature, issuer, audience and expiry of a raw Access
// JWT, then applies the email allowlist.
func (v *Verifier) Verify(ctx context.Context, raw string) (*Identity, error) {
	tok, err := v.verifier.Verify(ctx, raw)
	if err != nil {
		return nil, fmt.Errorf("cfaccess: %w", err)
	}
	var claims struct {
		Email      string `json:"email"`
		CommonName string `json:"common_name"`
	}
	if err := tok.Claims(&claims); err != nil {
		return nil, fmt.Errorf("cfaccess: reading claims: %w", err)
	}
	id := &Identity{
		Email:      claims.Email,
		Subject:    tok.Subject,
		CommonName: claims.CommonName,
		Expiry:     tok.Expiry,
	}
	if v.allowed != nil {
		if _, ok := v.allowed[strings.ToLower(id.Email)]; !ok || id.Email == "" {
			return id, ErrNotAllowed
		}
	}
	return id, nil
}

type ctxKey struct{}

// Middleware rejects requests without a valid Access JWT and makes the
// identity available to MCP tool handlers through req.Extra.TokenInfo
// (see IdentityFromTokenInfo).
//
// Failures are answered with 403, not 401: a request that reaches the origin
// without a valid assertion did not come through Access, and a 401 would make
// Claude start an OAuth flow against this server, which has none.
func (v *Verifier) Middleware(next http.Handler) http.Handler {
	// Hand the identity to the MCP SDK's bearer-token middleware so that the
	// SDK puts it in RequestExtra.TokenInfo and binds sessions to the user.
	sdkAuth := auth.RequireBearerToken(func(ctx context.Context, _ string, _ *http.Request) (*auth.TokenInfo, error) {
		id, ok := ctx.Value(ctxKey{}).(*Identity)
		if !ok {
			return nil, auth.ErrInvalidToken
		}
		return &auth.TokenInfo{
			UserID:     id.UserID(),
			Expiration: id.Expiry,
			Extra:      map[string]any{tokenInfoKey: *id},
		}, nil
	}, nil)(next)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := r.Header.Get(AssertionHeader)
		if raw == "" {
			v.logger.Warn("rejected request without Cloudflare Access assertion",
				"remote", r.RemoteAddr, "path", r.URL.Path)
			http.Error(w, "forbidden: request did not come through Cloudflare Access", http.StatusForbidden)
			return
		}
		id, err := v.Verify(r.Context(), raw)
		if err != nil {
			v.logger.Warn("rejected request with invalid Cloudflare Access assertion",
				"remote", r.RemoteAddr, "path", r.URL.Path, "email", emailOf(id), "err", err)
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		r = r.Clone(context.WithValue(r.Context(), ctxKey{}, id))
		// Replace whatever Authorization header Access forwarded (the opaque
		// OAuth token Claude sent) with the verified assertion.
		r.Header.Set("Authorization", "Bearer "+raw)
		sdkAuth.ServeHTTP(w, r)
	})
}

func emailOf(id *Identity) string {
	if id == nil {
		return ""
	}
	return id.Email
}

// IdentityFromTokenInfo returns the identity that Middleware stored in the
// TokenInfo of an MCP request (req.Extra.TokenInfo in a tool handler).
func IdentityFromTokenInfo(ti *auth.TokenInfo) (Identity, bool) {
	if ti == nil || ti.Extra == nil {
		return Identity{}, false
	}
	id, ok := ti.Extra[tokenInfoKey].(Identity)
	return id, ok
}
