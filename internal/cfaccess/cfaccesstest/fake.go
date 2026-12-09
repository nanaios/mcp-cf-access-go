// Package cfaccesstest provides a fake Cloudflare Access issuer for tests.
package cfaccesstest

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// Issuer serves a JWKS at /cdn-cgi/access/certs, like a Cloudflare Access
// team domain, and signs tokens with its key.
type Issuer struct {
	URL    string
	signer jose.Signer
}

// Claims are the token claims Sign puts in a token.
type Claims struct {
	Email      string
	Subject    string
	CommonName string
	Audience   []string
	Issuer     string        // defaults to the fake issuer's URL
	TTL        time.Duration // defaults to 5 minutes; negative means expired
}

// New starts a fake issuer that is shut down when the test ends.
func New(t testing.TB) *Issuer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const kid = "test-key"
	jwks := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
		Key: &key.PublicKey, KeyID: kid, Algorithm: string(jose.RS256), Use: "sig",
	}}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /cdn-cgi/access/certs", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jwks)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", kid))
	if err != nil {
		t.Fatal(err)
	}
	return &Issuer{URL: srv.URL, signer: signer}
}

// Sign returns a signed JWT with the given claims.
func (i *Issuer) Sign(t testing.TB, c Claims) string {
	t.Helper()
	iss := c.Issuer
	if iss == "" {
		iss = i.URL
	}
	ttl := c.TTL
	if ttl == 0 {
		ttl = 5 * time.Minute
	}
	now := time.Now()
	std := jwt.Claims{
		Issuer:   iss,
		Subject:  c.Subject,
		Audience: jwt.Audience(c.Audience),
		IssuedAt: jwt.NewNumericDate(now.Add(-time.Minute)),
		Expiry:   jwt.NewNumericDate(now.Add(ttl)),
	}
	extra := map[string]any{"type": "app"}
	if c.Email != "" {
		extra["email"] = c.Email
	}
	if c.CommonName != "" {
		extra["common_name"] = c.CommonName
	}
	raw, err := jwt.Signed(i.signer).Claims(std).Claims(extra).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
