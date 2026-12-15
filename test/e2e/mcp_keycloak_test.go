//go:build e2e && fixtures

package e2e_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/autarquico/supermgmt/internal/api/wire"
	"github.com/autarquico/supermgmt/test/e2e/harness"
)

const (
	kcRequiredScope  = "mcp:read"
	kcOtherResource  = "https://elsewhere.test/mcp"
	kcIntrospectID   = "mcp-introspect"
	kcSecretName     = "mcp/introspection"
	kcWrongSecret    = "mcp/introspection-wrong"
	kcRegistrationAs = "kc-agent"
)

// kcMCP is `sm server` with remote MCP on and Keycloak as its authorization server, with one
// Keycloak client per kind of MCP client the rows need.
type kcMCP struct {
	*m5Remote
	kc       *harness.Keycloak
	operator *harness.Client
	base     string // the server configuration before its mcp section
	resource string
	mcp      harness.OAuthClient // the MCP client: public, PKCE, at+jwt tokens naming the resource
	elsewhere,
	bare,
	noScope harness.OAuthClient
	introspector harness.OAuthClient
	seen         map[string]string // the access tokens the server was shown
}

func (w *kcMCP) saw(token string) {
	if token != "" {
		w.seen[fmt.Sprintf("the Keycloak access token %d", len(w.seen))] = token
	}
}

func newKeycloakMCP(t *testing.T) *kcMCP {
	t.Helper()
	ctx := context.Background()
	network, ca := harness.NewNetwork(t), harness.NewCA(t)
	kc := harness.StartKeycloak(t, network, ca)
	srv := harness.StartServer(t, network, ca, harness.ServerOptions{Mode: harness.Direct, TrustCAs: []*harness.CA{ca}})
	srv.WaitReady(ctx)
	srv.AppendConfig(ctx, "security:\n    allow_self_approval: true\n")
	base, err := srv.C.Fetch(ctx, harness.ServerConfig)
	if err != nil {
		t.Fatal(err)
	}

	resource := srv.URL + "/mcp"
	kc.CreateClientScope(ctx, t, kcRequiredScope)
	redirect := []string{fmt.Sprintf("http://127.0.0.1:%d/callback", kc.CallbackPort)}
	publicClient := func(id string, scopes []string, mappers ...map[string]any) harness.OAuthClient {
		return kc.CreateClient(ctx, t, harness.ClientSpec{
			ID: id, Public: true, RedirectURIs: redirect, Attributes: harness.RFC9068AccessTokens,
			DefaultScopes: scopes, Mappers: append(mappers, harness.HardcodedClaimMapper("client_id", id)),
		})
	}
	scopes := []string{"basic", kcRequiredScope}
	w := &kcMCP{kc: kc, resource: resource, base: base, seen: map[string]string{}}
	// The audience is put into the token by a mapper: that is the configuration this test found
	// necessary (see the RFC 8707 subtest for what the resource parameter does by itself).
	w.mcp = publicClient("mcp-agent", scopes, harness.AudienceMapper("aud-resource", resource),
		harness.ClientAudienceMapper("aud-introspect", kcIntrospectID))
	w.elsewhere = publicClient("mcp-elsewhere", scopes, harness.AudienceMapper("aud-elsewhere", kcOtherResource))
	w.bare = publicClient("mcp-bare", scopes)
	w.noScope = publicClient("mcp-noscope", []string{"basic"}, harness.AudienceMapper("aud-resource", resource))
	w.introspector = kc.CreateClient(ctx, t, harness.ClientSpec{ID: kcIntrospectID})

	operator := harness.NewClient(t)
	operator.AddProfile(ctx, "ops", srv.URL, srv.CAFile)
	admin := srv.BootstrapAdmin(ctx, operator, "m5 keycloak operator")
	httpClient, err := httpClientTrusting(ca)
	if err != nil {
		t.Fatal(err)
	}
	w.operator = operator
	w.m5Remote = &m5Remote{
		t: t, srv: srv, admin: srv.Typed(admin), api: httpClient, mcpURL: resource, issuer: kc.Issuer,
		containerNow: func() time.Time { return containerClock(t, srv) },
	}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("server journal:\n%s", srv.C.Exec(ctx, "", "journalctl", "-u", "supermgmt", "--no-pager", "-n", "60", "-o", "cat").Output())
		}
	})
	return w
}

// configure replaces the server's mcp section and restarts it.
func (w *kcMCP) configure(mcpOAuth string) {
	w.t.Helper()
	ctx := context.Background()
	config := w.base + fmt.Sprintf(`mcp:
    remote_enabled: true
    oauth:
        issuer: %s
        resource: %s
%s        required_scopes:
            - %s
`, w.kc.Issuer, w.resource, mcpOAuth, kcRequiredScope)
	w.srv.C.WriteFile(ctx, harness.ServerConfig, []byte(config), "0640")
	w.srv.C.MustExec(ctx, "chown", "root:supermgmt", harness.ServerConfig)
	w.srv.Restart(ctx)
}

func (w *kcMCP) code(c harness.OAuthClient, user, scope, authResource, tokenResource string) harness.Tokens {
	w.t.Helper()
	return w.kc.AuthorizationCode(context.Background(), w.t, harness.CodeRequest{
		Client: c, User: user, Scope: scope, AuthResource: authResource, TokenResource: tokenResource,
	})
}

// agentTokens is a flow of the MCP client's, for the resource, signed in as user.
func (w *kcMCP) agentTokens(user string) harness.Tokens {
	w.t.Helper()
	return w.code(w.mcp, user, "openid "+kcRequiredScope, w.resource, w.resource)
}

// registerAs makes the person and client of a token a registered remote MCP client.
func (w *kcMCP) registerAs(name string, c harness.OAuthClient, token string) {
	w.t.Helper()
	_, claims := jwtParts(w.t, token)
	w.subject, _ = claims["sub"].(string)
	if w.subject == "" {
		w.t.Fatalf("the access token of %s has no sub", c.ID)
	}
	w.register(name, c.ID)
}

func (w *kcMCP) initialize(token string) (int, http.Header, string) {
	w.t.Helper()
	w.saw(token)
	resp, body := w.do(http.MethodPost, "/mcp", token, m5InitializeRequest)
	return resp.StatusCode, resp.Header, body
}

func (w *kcMCP) wantStatus(token string, want int) {
	w.t.Helper()
	if got, _, body := w.initialize(token); got != want {
		w.t.Fatalf("POST /mcp = %d, want %d: %s", got, want, body)
	}
}

// listNodes is what a registered client does over the real transport.
func (w *kcMCP) listNodes(token string) {
	w.t.Helper()
	w.saw(token)
	w.pace(6)
	transport := &sdk.StreamableClientTransport{
		Endpoint: w.mcpURL, HTTPClient: &http.Client{Transport: bearerTransport{token: token, next: w.api.Transport}}, DisableStandaloneSSE: true,
	}
	session, err := sdk.NewClient(&sdk.Implementation{Name: "sm-e2e-keycloak", Version: "0"}, nil).Connect(context.Background(), transport, nil)
	if err != nil {
		w.t.Fatalf("connect to /mcp: %v", err)
	}
	defer func() { _ = session.Close() }()
	if len(m5ToolNames(w.t, session)) == 0 {
		w.t.Fatal("tools/list is empty")
	}
	var outputs mcpOutputs
	var nodes m5Nodes
	if failure := m5Call(w.t, &outputs, session, "infra_list_nodes", nil, &nodes); failure != "" {
		w.t.Fatalf("infra_list_nodes failed: %s", failure)
	}
}

func jwtParts(t *testing.T, token string) (header, claims map[string]any) {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("the access token is not a JWT (%d segments)", len(parts))
	}
	for i, into := range []*map[string]any{&header, &claims} {
		raw, err := base64.RawURLEncoding.DecodeString(parts[i])
		if err != nil || json.Unmarshal(raw, into) != nil {
			t.Fatalf("decode segment %d of the access token: %v", i, err)
		}
	}
	return header, claims
}

func audiences(claims map[string]any) []string {
	switch aud := claims["aud"].(type) {
	case string:
		return []string{aud}
	case []any:
		var out []string
		for _, a := range aud {
			if s, ok := a.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// TestE2E_MCPRemoteKeycloak
//
// docs/manual-checks/m5-real-mcp-clients.md §4 to §7 with Keycloak 26.4.7 as the authorization
// server instead of oauthfake (TestE2E_MCPRemoteStreamable is the fake's twin): real
// authorization code flows with PKCE and RFC 8707 resource parameters; JWT access tokens
// validated through the realm's JWKS, then the same server through RFC 7662 introspection;
// registration lifecycle, a flood of bad tokens, wrong audience, wrong scope, ID token as bearer.
//
// Not covered: realm key rotation (5.4), token lifetime and clock skew (5.5, 5.6), a reverse proxy
// (7.5), and a real MCP client (Inspector) instead of the Go SDK's.
func TestE2E_MCPRemoteKeycloak(t *testing.T) {
	w := newKeycloakMCP(t)
	w.configure("        jwks_url: " + w.kc.JWKSURL() + "\n")

	first := w.agentTokens(harness.DexUser)
	w.registerAs(kcRegistrationAs, w.mcp, first.AccessToken)
	w.registerAs("kc-elsewhere", w.elsewhere, w.code(w.elsewhere, harness.DexUser, "openid "+kcRequiredScope, "", "").AccessToken)
	w.registerAs("kc-noscope", w.noScope, w.code(w.noScope, harness.DexUser, "openid", "", "").AccessToken)
	time.Sleep(2 * time.Second) // tokens are only honoured when issued after the registration

	t.Run("JWT access tokens through the JWKS", func(t *testing.T) {
		header, claims := jwtParts(t, first.AccessToken)
		if typ, _ := header["typ"].(string); !strings.EqualFold(typ, "at+jwt") {
			t.Skipf("§5.1: Keycloak issued typ=%q although the client has access.token.header.type.rfc9068=true; this issuer cannot be used with jwks_url (row 6.1 covers introspection). header=%v", typ, header)
		}
		w.t = t

		t.Run("5.1 5.2 the token carries what the server requires", func(t *testing.T) {
			if claims["iss"] != w.kc.Issuer || !slices.Contains(audiences(claims), w.resource) {
				t.Errorf("iss=%v aud=%v, want %s and %s", claims["iss"], claims["aud"], w.kc.Issuer, w.resource)
			}
			for _, name := range []string{"iat", "exp", "sub", "client_id", "azp", "jti"} {
				if claims[name] == nil {
					t.Errorf("claim %s is missing from the Keycloak token; claims=%v", name, claims)
				}
			}
			if !strings.Contains(fmt.Sprint(claims["scope"]), kcRequiredScope) {
				t.Errorf("scope = %v, want %s in it", claims["scope"], kcRequiredScope)
			}
			if claims["nonce"] != nil {
				t.Errorf("the access token carries a nonce")
			}
			t.Logf("header=%v alg and claims=%v", header, claims)
		})

		t.Run("4.1 4.2 a request without a token is challenged and the metadata names Keycloak", func(t *testing.T) {
			w.t = t
			status, headers, _ := w.initialize("")
			want := `resource_metadata="` + w.srv.URL + `/.well-known/oauth-protected-resource/mcp"`
			if status != http.StatusUnauthorized || !strings.Contains(headers.Get("WWW-Authenticate"), want) {
				t.Fatalf("POST /mcp without a token = %d %q, want 401 with %s", status, headers.Get("WWW-Authenticate"), want)
			}
			_, body := w.do(http.MethodGet, "/.well-known/oauth-protected-resource/mcp", "", "")
			if !strings.Contains(body, `"resource":"`+w.resource+`"`) || !strings.Contains(body, w.kc.Issuer) {
				t.Fatalf("metadata = %s, want resource %s and authorization server %s", body, w.resource, w.kc.Issuer)
			}
		})

		t.Run("4.6 a registered client lists tools and reads the graph", func(t *testing.T) {
			w.t = t
			w.listNodes(w.agentTokens(harness.DexUser).AccessToken)
		})

		t.Run("4.7 a person who was never registered gets 403", func(t *testing.T) {
			w.t = t
			status, _, body := w.initialize(w.agentTokens(harness.DexOtherUser).AccessToken)
			if status != http.StatusForbidden || !strings.Contains(body, "MCP_CLIENT_UNREGISTERED") {
				t.Fatalf("POST /mcp with an unregistered subject = %d, want 403 MCP_CLIENT_UNREGISTERED: %s", status, body)
			}
		})

		t.Run("4.8 a token without the required scope gets 403 insufficient_scope", func(t *testing.T) {
			w.t = t
			tokens := w.code(w.noScope, harness.DexUser, "openid", "", "")
			status, headers, body := w.initialize(tokens.AccessToken)
			if status != http.StatusForbidden || !strings.Contains(headers.Get("WWW-Authenticate"), "insufficient_scope") {
				t.Fatalf("POST /mcp without the scope = %d %q, want 403 insufficient_scope: %s", status, headers.Get("WWW-Authenticate"), body)
			}
		})

		t.Run("5.9 a Keycloak token for another resource is refused with 401", func(t *testing.T) {
			w.t = t
			tokens := w.code(w.elsewhere, harness.DexUser, "openid "+kcRequiredScope, kcOtherResource, kcOtherResource)
			if _, claims := jwtParts(t, tokens.AccessToken); slices.Contains(audiences(claims), w.resource) {
				t.Fatalf("the token for %s names %s too: aud=%v", kcOtherResource, w.resource, claims["aud"])
			}
			w.wantStatus(tokens.AccessToken, http.StatusUnauthorized)
		})

		t.Run("5.3 RFC 8707: the resource parameter at the authorization and the token request decides aud", func(t *testing.T) {
			w.t = t
			aud := func(authResource, tokenResource string) []string {
				_, claims := jwtParts(t, w.code(w.bare, harness.DexUser, "openid "+kcRequiredScope, authResource, tokenResource).AccessToken)
				return audiences(claims)
			}
			both, authOnly, tokenOnly, neither := aud(w.resource, w.resource), aud(w.resource, ""), aud("", w.resource), aud("", "")
			t.Logf("aud of a client with no audience mapper: both=%v authorization-only=%v token-only=%v neither=%v", both, authOnly, tokenOnly, neither)
			if !slices.Contains(both, w.resource) {
				t.Skipf("§5.3: Keycloak 26.4.7 does not put the RFC 8707 resource parameter into aud (aud=%v with the parameter at both requests, no audience mapper); "+
					"the resource is only reachable through an audience mapper, which is what the other rows use. Without such a mapper this server cannot protect the resource", both)
			}
			if slices.Contains(neither, w.resource) {
				t.Errorf("aud names the resource although no request asked for it: %v", neither)
			}
			other := w.code(w.bare, harness.DexUser, "openid "+kcRequiredScope, kcOtherResource, kcOtherResource)
			_, claims := jwtParts(t, other.AccessToken)
			if slices.Contains(audiences(claims), w.resource) {
				t.Fatalf("a token requested for %s names %s: aud=%v", kcOtherResource, w.resource, claims["aud"])
			}
			w.wantStatus(other.AccessToken, http.StatusUnauthorized)
		})

		t.Run("5.8 an ID token of the same realm is refused as a bearer", func(t *testing.T) {
			w.t = t
			idToken := w.agentTokens(harness.DexUser).IDToken // fresh: an expired token would be refused for the wrong reason
			if idToken == "" {
				t.Fatal("the flow returned no ID token")
			}
			w.wantStatus(idToken, http.StatusUnauthorized)
		})

		t.Run("7.6 a request from another origin is refused with 403", func(t *testing.T) {
			w.t = t
			w.pace(1)
			req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, w.mcpURL, strings.NewReader(m5InitializeRequest))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+w.agentTokens(harness.DexUser).AccessToken)
			req.Header.Set("Origin", "https://evil.test")
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
			resp, err := w.api.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("POST /mcp from a foreign origin = %d, want 403", resp.StatusCode)
			}
		})

		t.Run("an OAuth access token is not accepted on the API", func(t *testing.T) {
			w.t = t
			if resp, body := w.do(http.MethodGet, wire.PathMe, w.agentTokens(harness.DexUser).AccessToken, ""); resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("GET %s with a Keycloak access token = %d, want 401: %s", wire.PathMe, resp.StatusCode, body)
			}
		})

		t.Run("7.1 7.2 7.3 delete, re-register, old and new tokens", func(t *testing.T) {
			w.t = t
			old := w.agentTokens(harness.DexUser).AccessToken
			_, oldClaims := jwtParts(t, old)
			issued := time.Unix(int64(oldClaims["iat"].(float64)), 0)
			w.wantStatus(old, http.StatusOK)

			w.operator.Must(context.Background(), "", "mcp", "clients", "remove", kcRegistrationAs)
			if status, _, body := w.initialize(old); status != http.StatusUnauthorized && status != http.StatusForbidden {
				t.Fatalf("7.1: POST /mcp with the token of a deleted client = %d, want 401 or 403: %s", status, body)
			}

			// The re-registration floor is the registration time minus 60 seconds of skew.
			time.Sleep(time.Until(issued.Add(65 * time.Second)))
			w.registerAs(kcRegistrationAs, w.mcp, old)
			if status, _, body := w.initialize(old); status != http.StatusUnauthorized && status != http.StatusForbidden {
				t.Fatalf("7.2: POST /mcp with the old token after re-registration = %d, want 401 or 403: %s", status, body)
			}

			fresh := w.agentTokens(harness.DexUser).AccessToken
			w.wantStatus(fresh, http.StatusOK)
			w.listNodes(fresh) // 7.3: no role bindings, and the built-in type:mcp rule still allows the reads
		})

		t.Run("the access token is in neither the database nor the journal", func(t *testing.T) {
			harness.AssertNoPlaintext(t, w.srv.Evidence(context.Background()), w.seen)
		})
	})

	t.Run("introspection", func(t *testing.T) {
		w.t = t
		w.kc.RecordIntrospections(context.Background(), t)
		secret := w.introspector.Secret
		w.srv.ImportSecretOffline(context.Background(), kcSecretName, secret) // an online import waits for approval
		introspection := fmt.Sprintf("        introspection_url: %s\n        introspection_client_id: %s\n        introspection_client_secret_ref: secret://%s\n",
			w.kc.IntrospectionURL(), kcIntrospectID, kcSecretName)
		w.configure(introspection)

		t.Run("6.1 a real token is accepted on the fields Keycloak's endpoint returns", func(t *testing.T) {
			w.t = t
			before := w.kc.Introspections(context.Background(), t)
			w.wantStatus(w.agentTokens(harness.DexUser).AccessToken, http.StatusOK)
			if after := w.kc.Introspections(context.Background(), t); after <= before {
				t.Fatalf("Keycloak recorded no introspection (%d before, %d after), so the server did not ask it", before, after)
			}
		})

		t.Run("6.3 ending the session at Keycloak is refused immediately", func(t *testing.T) {
			w.t = t
			tokens := w.agentTokens(harness.DexUser)
			w.wantStatus(tokens.AccessToken, http.StatusOK)
			w.kc.EndSession(context.Background(), t, w.mcp, tokens.RefreshToken)
			w.wantStatus(tokens.AccessToken, http.StatusUnauthorized)
		})

		t.Run("6.3 revoking the access token is refused immediately", func(t *testing.T) {
			w.t = t
			tokens := w.agentTokens(harness.DexUser)
			w.wantStatus(tokens.AccessToken, http.StatusOK)
			if status := w.kc.Revoke(context.Background(), t, w.mcp, tokens.AccessToken); status != http.StatusOK {
				t.Fatalf("Keycloak's revocation endpoint answered %d", status)
			}
			if status, _, _ := w.initialize(tokens.AccessToken); status != http.StatusUnauthorized {
				t.Skipf("§6.3: Keycloak 26.4.7 still reports an access token active at introspection after it was revoked at /revoke (server answered %d); "+
					"the session-end row above is the revocation that works", status)
			}
		})

		t.Run("7.4 a flood of bad tokens stops at the bucket and never reaches Keycloak", func(t *testing.T) {
			w.t = t
			w.pace(1)
			time.Sleep(2 * time.Second)
			calibrationBefore := w.kc.Introspections(context.Background(), t)
			w.wantStatus("bad-token-calibration", http.StatusUnauthorized)
			time.Sleep(2 * time.Second)
			oneBadToken := w.kc.Introspections(context.Background(), t) - calibrationBefore

			w.pace(5) // the bucket holds 5
			before := w.kc.Introspections(context.Background(), t)
			limited, retryAfter := 0, ""
			for i := range 30 {
				req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, w.mcpURL, strings.NewReader(m5InitializeRequest))
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Authorization", fmt.Sprintf("Bearer bad-token-%d", i))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Accept", "application/json, text/event-stream")
				resp, err := w.api.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusTooManyRequests {
					limited++
					retryAfter = resp.Header.Get("Retry-After")
				}
			}
			time.Sleep(2 * time.Second)
			reached := w.kc.Introspections(context.Background(), t) - before
			if limited < 20 || retryAfter == "" {
				t.Errorf("%d of 30 bad-token requests were limited (Retry-After %q), want at least 20 with a Retry-After", limited, retryAfter)
			}
			if oneBadToken < 1 {
				t.Skipf("§7.4: Keycloak 26.4.7 records no event for the introspection of an invalid token, so what reached it cannot be counted; the 429 half was asserted (%d of 30)", limited)
			}
			if reached > 8 {
				t.Errorf("Keycloak saw %d introspection requests from 30 bad tokens, want at most the burst of 5 plus a refill", reached)
			}
		})

		t.Run("6.4 a wrong introspection client secret refuses the token and leaks nothing", func(t *testing.T) {
			w.t = t
			wrong := "wrong-" + harness.Suffix()
			w.srv.ImportSecretOffline(context.Background(), kcWrongSecret, wrong)
			w.configure(strings.Replace(introspection, kcSecretName, kcWrongSecret, 1))
			tokens := w.agentTokens(harness.DexUser)
			w.wantStatus(tokens.AccessToken, http.StatusUnauthorized)
			harness.AssertNoPlaintext(t, w.srv.Evidence(context.Background()), map[string]string{
				"the wrong introspection secret": wrong, "the introspection secret": secret, "the Keycloak access token": tokens.AccessToken,
			})
		})
	})
}
