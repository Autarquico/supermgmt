//go:build e2e

package harness

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"
)

// The helpers below make Keycloak an OAuth authorization server for a resource server under
// test (an MCP client's tokens, RFC 8707 resource indicators, introspection, revocation).

// JWKSURL is the realm's JWKS, which a resource server validates JWT access tokens with.
func (k *Keycloak) JWKSURL() string { return k.Issuer + "/protocol/openid-connect/certs" }

// IntrospectionURL is the realm's RFC 7662 endpoint.
func (k *Keycloak) IntrospectionURL() string {
	return k.Issuer + "/protocol/openid-connect/token/introspect"
}

// CreateClientScope adds a client scope whose name appears in the access token's scope claim
// once a client has it as a default scope.
func (k *Keycloak) CreateClientScope(ctx context.Context, t testing.TB, name string) {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"name": name, "protocol": "openid-connect",
		"attributes": map[string]string{"include.in.token.scope": "true", "display.on.consent.screen": "false"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if body, status := k.request(ctx, t, http.MethodPost, "/admin/realms/"+KeycloakRealm+"/client-scopes", k.AdminToken(ctx, t), "application/json", string(payload)); status != http.StatusCreated {
		t.Fatalf("create keycloak client scope %s: %d %s", name, status, body)
	}
}

// Tokens are what an authorization code exchange returns.
type Tokens struct {
	AccessToken, IDToken, RefreshToken string
}

// CodeRequest is one authorization code flow with PKCE, run by a browser signed in as User.
// AuthResource and TokenResource are the RFC 8707 resource parameters of the authorization and
// of the token request; empty means the parameter is not sent.
type CodeRequest struct {
	Client                      OAuthClient
	User                        string
	Scope                       string
	AuthResource, TokenResource string
}

// AuthorizationCode runs the flow against the loopback callback (CallbackPort, which the client's
// redirect URIs must list) and returns the tokens the token endpoint issued.
func (k *Keycloak) AuthorizationCode(ctx context.Context, t testing.TB, r CodeRequest) Tokens {
	t.Helper()
	callback := fmt.Sprintf("http://127.0.0.1:%d/callback", k.CallbackPort)
	verifier := rand.Text() + rand.Text()
	challenge := sha256.Sum256([]byte(verifier))
	state := rand.Text()

	codes := make(chan url.Values, 1)
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", k.CallbackPort))
	if err != nil {
		t.Fatalf("listen on the callback port: %v", err)
	}
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		select {
		case codes <- req.URL.Query():
		default:
		}
		w.WriteHeader(http.StatusOK)
	})}
	go func() { _ = srv.Serve(listener) }()
	defer func() { _ = srv.Close() }()

	q := url.Values{
		"response_type": {"code"}, "client_id": {r.Client.ID}, "redirect_uri": {callback}, "scope": {r.Scope}, "state": {state},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"},
	}
	if r.AuthResource != "" {
		q.Set("resource", r.AuthResource)
	}
	if _, err := k.NewBrowser().As(r.User).SignIn(ctx, k.Issuer+"/protocol/openid-connect/auth?"+q.Encode()); err != nil {
		t.Fatalf("authorization request of %s: %v", r.Client.ID, err)
	}
	var got url.Values
	select {
	case got = <-codes:
	case <-time.After(10 * time.Second):
		t.Fatalf("the authorization request of %s never reached the callback", r.Client.ID)
	}
	if got.Get("state") != state || got.Get("code") == "" {
		t.Fatalf("authorization response of %s: error=%q description=%q", r.Client.ID, got.Get("error"), got.Get("error_description"))
	}

	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {got.Get("code")}, "redirect_uri": {callback},
		"client_id": {r.Client.ID}, "code_verifier": {verifier},
	}
	if r.Client.Secret != "" {
		form.Set("client_secret", r.Client.Secret)
	}
	if r.TokenResource != "" {
		form.Set("resource", r.TokenResource)
	}
	body, status := k.request(ctx, t, http.MethodPost, "/realms/"+KeycloakRealm+"/protocol/openid-connect/token", "", "application/x-www-form-urlencoded", form.Encode())
	if status != http.StatusOK {
		t.Fatalf("token request of %s: %d %s", r.Client.ID, status, body)
	}
	var out struct {
		AccessToken  string `json:"access_token"`
		IDToken      string `json:"id_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.AccessToken == "" {
		t.Fatalf("token response of %s: %v", r.Client.ID, err)
	}
	return Tokens{AccessToken: out.AccessToken, IDToken: out.IDToken, RefreshToken: out.RefreshToken}
}

// Revoke revokes an access token at the revocation endpoint (RFC 7009) and returns the status.
func (k *Keycloak) Revoke(ctx context.Context, t testing.TB, c OAuthClient, accessToken string) int {
	t.Helper()
	form := url.Values{"client_id": {c.ID}, "token": {accessToken}, "token_type_hint": {"access_token"}}
	if c.Secret != "" {
		form.Set("client_secret", c.Secret)
	}
	_, status := k.request(ctx, t, http.MethodPost, "/realms/"+KeycloakRealm+"/protocol/openid-connect/revoke", "", "application/x-www-form-urlencoded", form.Encode())
	return status
}

// EndSession ends the user session a refresh token belongs to (the logout endpoint).
func (k *Keycloak) EndSession(ctx context.Context, t testing.TB, c OAuthClient, refreshToken string) {
	t.Helper()
	form := url.Values{"client_id": {c.ID}, "refresh_token": {refreshToken}}
	if c.Secret != "" {
		form.Set("client_secret", c.Secret)
	}
	if body, status := k.request(ctx, t, http.MethodPost, "/realms/"+KeycloakRealm+"/protocol/openid-connect/logout", "", "application/x-www-form-urlencoded", form.Encode()); status != http.StatusNoContent {
		t.Fatalf("keycloak logout: %d %s", status, body)
	}
}

// RecordIntrospections turns on the realm's event store for token introspection, so a test can
// count the requests the authorization server really received.
func (k *Keycloak) RecordIntrospections(ctx context.Context, t testing.TB) {
	t.Helper()
	payload := `{"eventsEnabled":true,"enabledEventTypes":["INTROSPECT_TOKEN","INTROSPECT_TOKEN_ERROR"],"eventsListeners":["jboss-logging"]}`
	if body, status := k.request(ctx, t, http.MethodPut, "/admin/realms/"+KeycloakRealm+"/events/config", k.AdminToken(ctx, t), "application/json", payload); status != http.StatusNoContent {
		t.Fatalf("enable keycloak events: %d %s", status, body)
	}
}

// Introspections is the number of introspection requests recorded since RecordIntrospections.
func (k *Keycloak) Introspections(ctx context.Context, t testing.TB) int {
	t.Helper()
	total := 0
	for _, eventType := range []string{"INTROSPECT_TOKEN", "INTROSPECT_TOKEN_ERROR"} {
		body, status := k.request(ctx, t, http.MethodGet, "/admin/realms/"+KeycloakRealm+"/events?max=1000&type="+eventType, k.AdminToken(ctx, t), "application/json", "")
		if status != http.StatusOK {
			t.Fatalf("list keycloak events: %d %s", status, body)
		}
		var events []json.RawMessage
		if err := json.Unmarshal(body, &events); err != nil {
			t.Fatalf("list keycloak events: %v", err)
		}
		total += len(events)
	}
	return total
}
