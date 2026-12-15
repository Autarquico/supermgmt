//go:build e2e

package harness

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// KeycloakImage is pinned by digest (the multi-arch index of 26.4.7).
const KeycloakImage = "quay.io/keycloak/keycloak:26.4.7@sha256:9409c59bdfb65dbffa20b11e6f18b8abb9281d480c7ca402f51ed3d5977e6007"

// KeycloakHost is the name Keycloak is reached by, from containers and in its issuer URL.
const KeycloakHost = "keycloak"

// KeycloakRealm is the realm the helper imports; its users are the Dex users (same emails and
// password), so a test can sign the same people in through either provider.
const KeycloakRealm = "supermgmt"

// OAuthClient is a client registered at the authorization server. Secret is empty for a public client.
type OAuthClient struct {
	ID, Secret string
}

// ClientSpec describes a client for Keycloak.CreateClient.
type ClientSpec struct {
	ID           string
	Public       bool     // no client secret
	RedirectURIs []string // exact URIs for the authorization code flow
	DeviceGrant  bool     // allow the OAuth 2.0 device authorization grant
	// Attributes are further client attributes (for example RFC9068AccessTokens).
	Attributes map[string]string
	// DefaultScopes, when set, replaces the realm's default client scopes ("basic" carries sub).
	DefaultScopes []string
	// Mappers are protocol mappers of the client (see AudienceMapper, HardcodedClaimMapper).
	Mappers []map[string]any
}

// RFC9068AccessTokens makes a client's access tokens carry the header type "at+jwt".
var RFC9068AccessTokens = map[string]string{"access.token.header.type.rfc9068": "true"}

// AudienceMapper adds a fixed audience (a resource URI) to the access token's aud and to its
// introspection response.
func AudienceMapper(name, audience string) map[string]any {
	return audienceMapper(name, "included.custom.audience", audience)
}

// ClientAudienceMapper adds a client's id to the access token's aud and to its introspection
// response. It is a mapper of its own: Keycloak reads the custom audience only when a mapper
// names no client.
func ClientAudienceMapper(name, clientID string) map[string]any {
	return audienceMapper(name, "included.client.audience", clientID)
}

func audienceMapper(name, key, audience string) map[string]any {
	return map[string]any{"name": name, "protocol": "openid-connect", "protocolMapper": "oidc-audience-mapper", "config": map[string]string{
		key: audience, "access.token.claim": "true", "id.token.claim": "false", "introspection.token.claim": "true",
	}}
}

// HardcodedClaimMapper adds a string claim with a fixed value to the access token and to its
// introspection response.
func HardcodedClaimMapper(claim, value string) map[string]any {
	return map[string]any{"name": "claim-" + claim, "protocol": "openid-connect", "protocolMapper": "oidc-hardcoded-claim-mapper", "config": map[string]string{
		"claim.name": claim, "claim.value": value, "jsonType.label": "String",
		"access.token.claim": "true", "id.token.claim": "false", "introspection.token.claim": "true", "userinfo.token.claim": "false",
	}}
}

// Keycloak is a running Keycloak (start-dev, HTTPS, in-memory H2) with the realm KeycloakRealm.
// It is an OIDC provider for the server and, through CreateClient and AdminToken, an OAuth
// authorization server a test can register further clients at (for example an MCP client whose
// access tokens name a resource, RFC 8707).
type Keycloak struct {
	Container     *Container
	Issuer        string // https://keycloak:8443/realms/supermgmt
	AdminUser     string
	AdminPassword string
	// Confidential is the client the SuperMgmt server uses: authorization code on the loopback
	// callback and the device grant.
	Confidential OAuthClient
	// Public is a public client (device grant and loopback code flow, PKCE).
	Public       OAuthClient
	CallbackPort int
	hostPort     int
	ca           *CA
}

// StartKeycloak runs Keycloak behind a certificate from ca, waits until it is ready and imports
// the realm with its users and the two clients. Keycloak is slow to boot: allow a few minutes.
func StartKeycloak(t testing.TB, net *Network, ca *CA) *Keycloak {
	t.Helper()
	ctx := context.Background()
	k := &Keycloak{
		Issuer:        "https://" + KeycloakHost + ":8443/realms/" + KeycloakRealm,
		AdminUser:     "kcadmin",
		AdminPassword: "e2e-" + strings.ToLower(rand.Text()),
		CallbackPort:  FreePort(t),
		ca:            ca,
	}
	dir := t.TempDir()
	certPath, keyPath := ca.Issue(t, []string{KeycloakHost}, nil).WriteTo(t, dir, "keycloak")
	_ = os.Chmod(keyPath, 0o644) // throwaway key; the keycloak user must read it
	k.Container = Start(t, RunOptions{
		Image: KeycloakImage, Network: net.Name, Aliases: []string{KeycloakHost}, Publish: []string{"8443"},
		Env: map[string]string{"KC_BOOTSTRAP_ADMIN_USERNAME": k.AdminUser, "KC_BOOTSTRAP_ADMIN_PASSWORD": k.AdminPassword},
		Cmd: []string{
			"start-dev", "--hostname=https://" + KeycloakHost + ":8443", "--https-port=8443",
			"--https-certificate-file=/opt/keycloak/conf/server.crt", "--https-certificate-key-file=/opt/keycloak/conf/server.key",
		},
		Files: map[string]string{"/opt/keycloak/conf/server.crt": certPath, "/opt/keycloak/conf/server.key": keyPath},
	})
	k.hostPort = k.Container.HostPort("8443")
	k.waitReady(t)
	k.importRealm(ctx, t)
	return k
}

func (k *Keycloak) waitReady(t testing.TB) {
	t.Helper()
	httpc := k.httpClient(true)
	deadline := Now().Add(4 * time.Minute)
	for Now().Before(deadline) {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://"+KeycloakHost+":8443/realms/master/.well-known/openid-configuration", nil)
		if err != nil {
			t.Fatal(err)
		}
		if resp, err := httpc.Do(req); err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(2 * time.Second)
	}
	t.Fatalf("keycloak did not become ready\n%s", tail(k.Container.Logs(), 3000))
}

// httpClient trusts only the test CA and resolves the Keycloak name to the published port.
func (k *Keycloak) httpClient(followRedirects bool) *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	c := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: k.ca.Pool(), MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if host, _, err := net.SplitHostPort(addr); err == nil && host == KeycloakHost {
				addr = net.JoinHostPort("127.0.0.1", strconv.Itoa(k.hostPort))
			}
			return dialer.DialContext(ctx, network, addr)
		},
	}}
	if !followRedirects {
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	return c
}

// AdminToken is an access token of the master realm administrator (admin-cli, password grant).
func (k *Keycloak) AdminToken(ctx context.Context, t testing.TB) string {
	t.Helper()
	form := url.Values{"grant_type": {"password"}, "client_id": {"admin-cli"}, "username": {k.AdminUser}, "password": {k.AdminPassword}}
	body, status := k.request(ctx, t, http.MethodPost, "/realms/master/protocol/openid-connect/token", "", "application/x-www-form-urlencoded", form.Encode())
	if status != http.StatusOK {
		t.Fatalf("keycloak admin token: %d %s", status, body)
	}
	var token struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &token); err != nil || token.AccessToken == "" {
		t.Fatalf("keycloak admin token: %v %s", err, body)
	}
	return token.AccessToken
}

func (k *Keycloak) request(ctx context.Context, t testing.TB, method, path, bearer, contentType, payload string) ([]byte, int) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, method, "https://"+KeycloakHost+":8443"+path, strings.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", contentType)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := k.httpClient(true).Do(req)
	if err != nil {
		t.Fatalf("keycloak %s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return body, resp.StatusCode
}

// importRealm creates the realm with its users and the two clients in one call, which is what a
// realm import does (the admin API takes the full representation).
func (k *Keycloak) importRealm(ctx context.Context, t testing.TB) {
	t.Helper()
	user := func(email, first string) map[string]any {
		return map[string]any{
			"username": email, "email": email, "emailVerified": true, "enabled": true,
			"firstName": first, "lastName": "Example",
			"credentials": []map[string]any{{"type": "password", "value": DexPassword, "temporary": false}},
		}
	}
	k.Confidential = OAuthClient{ID: "supermgmt", Secret: "e2e-" + strings.ToLower(rand.Text())}
	k.Public = OAuthClient{ID: "supermgmt-public"}
	callback := []string{fmt.Sprintf("http://127.0.0.1:%d/callback", k.CallbackPort)}
	realm := map[string]any{
		"realm": KeycloakRealm, "enabled": true, "sslRequired": "external",
		"users": []map[string]any{user(DexUser, "Admin"), user(DexOtherUser, "Viewer")},
		"clients": []map[string]any{
			clientRepresentation(ClientSpec{ID: k.Confidential.ID, RedirectURIs: callback, DeviceGrant: true}, k.Confidential.Secret),
			clientRepresentation(ClientSpec{ID: k.Public.ID, Public: true, RedirectURIs: callback, DeviceGrant: true}, ""),
		},
	}
	payload, err := json.Marshal(realm)
	if err != nil {
		t.Fatal(err)
	}
	if body, status := k.request(ctx, t, http.MethodPost, "/admin/realms", k.AdminToken(ctx, t), "application/json", string(payload)); status != http.StatusCreated {
		t.Fatalf("import the keycloak realm: %d %s", status, body)
	}
}

func clientRepresentation(s ClientSpec, secret string) map[string]any {
	rep := map[string]any{
		"clientId": s.ID, "enabled": true, "publicClient": s.Public, "protocol": "openid-connect",
		"standardFlowEnabled": true, "directAccessGrantsEnabled": false, "redirectUris": s.RedirectURIs,
		"attributes": map[string]string{"oauth2.device.authorization.grant.enabled": strconv.FormatBool(s.DeviceGrant)},
	}
	attributes := rep["attributes"].(map[string]string)
	for k, v := range s.Attributes {
		attributes[k] = v
	}
	if !s.Public {
		rep["secret"] = secret
	}
	if s.DefaultScopes != nil {
		rep["defaultClientScopes"] = s.DefaultScopes
	}
	if s.Mappers != nil {
		rep["protocolMappers"] = s.Mappers
	}
	return rep
}

// CreateClient registers a client in the realm. A confidential client gets a generated secret.
func (k *Keycloak) CreateClient(ctx context.Context, t testing.TB, spec ClientSpec) OAuthClient {
	t.Helper()
	c := OAuthClient{ID: spec.ID}
	if !spec.Public {
		c.Secret = "e2e-" + strings.ToLower(rand.Text())
	}
	payload, err := json.Marshal(clientRepresentation(spec, c.Secret))
	if err != nil {
		t.Fatal(err)
	}
	if body, status := k.request(ctx, t, http.MethodPost, "/admin/realms/"+KeycloakRealm+"/clients", k.AdminToken(ctx, t), "application/json", string(payload)); status != http.StatusCreated {
		t.Fatalf("create keycloak client %s: %d %s", spec.ID, status, body)
	}
	return c
}

// CreateUser adds a user to the realm with DexPassword as password (and the other attributes
// Keycloak's user profile asks for, so signing in shows no extra page).
func (k *Keycloak) CreateUser(ctx context.Context, t testing.TB, email string, emailVerified bool) {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"username": email, "email": email, "emailVerified": emailVerified, "enabled": true,
		"firstName": "Guest", "lastName": "Example",
		"credentials": []map[string]any{{"type": "password", "value": DexPassword, "temporary": false}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if body, status := k.request(ctx, t, http.MethodPost, "/admin/realms/"+KeycloakRealm+"/users", k.AdminToken(ctx, t), "application/json", string(payload)); status != http.StatusCreated {
		t.Fatalf("create keycloak user %s: %d %s", email, status, body)
	}
}

// DeviceAuthorization is the answer to a device authorization request.
type DeviceAuthorization struct {
	DeviceCode, UserCode, VerificationURI string
}

// DeviceAuthorization starts a device grant for a client the way a client without a browser
// does: a form POST with its id (and secret, when it has one).
func (k *Keycloak) DeviceAuthorization(ctx context.Context, t testing.TB, c OAuthClient) DeviceAuthorization {
	t.Helper()
	form := url.Values{"client_id": {c.ID}, "scope": {"openid"}}
	if c.Secret != "" {
		form.Set("client_secret", c.Secret)
	}
	body, status := k.request(ctx, t, http.MethodPost, "/realms/"+KeycloakRealm+"/protocol/openid-connect/auth/device", "", "application/x-www-form-urlencoded", form.Encode())
	if status != http.StatusOK {
		t.Fatalf("keycloak device authorization for %s: %d %s", c.ID, status, body)
	}
	var out struct {
		DeviceCode      string `json:"device_code"`
		UserCode        string `json:"user_code"`
		VerificationURI string `json:"verification_uri"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.DeviceCode == "" || out.UserCode == "" {
		t.Fatalf("keycloak device authorization for %s: %v %s", c.ID, err, body)
	}
	return DeviceAuthorization{DeviceCode: out.DeviceCode, UserCode: out.UserCode, VerificationURI: out.VerificationURI}
}

// KeycloakBrowser is the person's browser for Keycloak: it follows redirects, fills in the
// login, device-code and consent pages and stops at the first redirect that leaves Keycloak.
type KeycloakBrowser struct {
	client *http.Client
	user   string
}

// NewBrowser returns a browser with its own cookie jar, signed in as DexUser unless As says otherwise.
func (k *Keycloak) NewBrowser() *KeycloakBrowser {
	c := k.httpClient(false)
	c.Jar, _ = cookiejar.New(nil)
	return &KeycloakBrowser{client: c, user: DexUser}
}

// As signs the browser in as another user of the realm.
func (b *KeycloakBrowser) As(user string) *KeycloakBrowser { b.user = user; return b }

// SignIn opens an authorization URL and signs in. The redirect that leaves Keycloak (the
// loopback callback of `sm login`) is requested and its status returned.
func (b *KeycloakBrowser) SignIn(ctx context.Context, authURL string) (int, error) {
	return b.walk(ctx, authURL, "")
}

// ApproveDevice opens the verification page with the user code in its query (RFC 8628 §3.3.1),
// signs in and consents. Keycloak's code-entry form posts to the same path as its device
// authorization endpoint, which answers a browser without a client_id with invalid_client.
func (b *KeycloakBrowser) ApproveDevice(ctx context.Context, verificationURI, userCode string) (int, error) {
	u, err := url.Parse(verificationURI)
	if err != nil {
		return 0, err
	}
	q := u.Query()
	q.Set("user_code", userCode)
	u.RawQuery = q.Encode()
	return b.walk(ctx, u.String(), userCode)
}

var (
	formTag     = regexp.MustCompile(`(?is)<form\b[^>]*\baction="([^"]*)"[^>]*>(.*?)</form>`)
	hiddenInput = regexp.MustCompile(`(?i)<input\b[^>]*\btype="hidden"[^>]*>`)
	attrName    = regexp.MustCompile(`(?i)\bname="([^"]*)"`)
	attrValue   = regexp.MustCompile(`(?i)\bvalue="([^"]*)"`)
)

func (b *KeycloakBrowser) walk(ctx context.Context, target, userCode string) (int, error) {
	current := target
	method, form := http.MethodGet, url.Values(nil)
	for range maxHops {
		resp, err := b.do(ctx, method, current, form)
		if err != nil {
			return 0, err
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		base, _ := url.Parse(current)
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			loc, err := resp.Location()
			if err != nil {
				return resp.StatusCode, err
			}
			next := base.ResolveReference(loc)
			if next.Hostname() != KeycloakHost {
				leave, err := b.do(ctx, http.MethodGet, next.String(), nil)
				if err != nil {
					return 0, fmt.Errorf("callback %s: %w", next.Redacted(), err)
				}
				_ = leave.Body.Close()
				return leave.StatusCode, nil
			}
			current, method, form = next.String(), http.MethodGet, nil
			continue
		}
		if resp.StatusCode != http.StatusOK {
			return resp.StatusCode, fmt.Errorf("unexpected page %s (%d): %.300s", base.Path, resp.StatusCode, body)
		}
		m := formTag.FindSubmatch(body)
		if m == nil {
			return b.finish(base, body, resp.StatusCode)
		}
		action, err := base.Parse(html.UnescapeString(string(m[1])))
		if err != nil {
			return 0, err
		}
		form = hiddenFields(m[2])
		switch {
		case bytes.Contains(m[2], []byte(`name="username"`)):
			form.Set("username", b.user)
			form.Set("password", DexPassword)
		case bytes.Contains(m[2], []byte(`name="device_user_code"`)):
			form.Set("device_user_code", userCode)
		case bytes.Contains(m[2], []byte(`name="accept"`)):
			form.Set("accept", "Yes")
		default:
			return resp.StatusCode, fmt.Errorf("unexpected form on %s: %.300s", base.Path, m[2])
		}
		current, method = action.String(), http.MethodPost
	}
	return 0, fmt.Errorf("too many redirects from %s", current)
}

// finish classifies Keycloak's last page for the device flow, which ends on a page of its own.
func (b *KeycloakBrowser) finish(base *url.URL, body []byte, status int) (int, error) {
	text := strings.ToLower(string(body))
	switch {
	case strings.Contains(text, "successful"):
		return status, nil
	default:
		return status, fmt.Errorf("unexpected final page %s: %.300s", base.Path, body)
	}
}

func hiddenFields(formHTML []byte) url.Values {
	values := url.Values{}
	for _, tag := range hiddenInput.FindAll(formHTML, -1) {
		name := attrName.FindSubmatch(tag)
		if name == nil {
			continue
		}
		var value string
		if v := attrValue.FindSubmatch(tag); v != nil {
			value = html.UnescapeString(string(v[1]))
		}
		values.Set(string(name[1]), value)
	}
	return values
}

func (b *KeycloakBrowser) do(ctx context.Context, method, target string, form url.Values) (*http.Response, error) {
	var body io.Reader
	if method == http.MethodPost {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return nil, err
	}
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	return b.client.Do(req)
}

// EnableOIDCKeycloak points a server that has started once at Keycloak, as EnableOIDC does for Dex.
func (s *Server) EnableOIDCKeycloak(ctx context.Context, k *Keycloak) {
	s.t.Helper()
	s.enableOIDC(ctx, k.Issuer, k.Confidential.ID, k.Confidential.Secret)
}
