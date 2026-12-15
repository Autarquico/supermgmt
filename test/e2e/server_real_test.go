//go:build e2e

package e2e_test

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/autarquico/supermgmt/internal/domain"
	"github.com/autarquico/supermgmt/test/e2e/harness"
)

// kcWorld is Keycloak as the identity provider of a server: the second real OIDC provider next
// to Dex (docs/manual-checks/m2-handoff.md §5).
type kcWorld struct {
	net *harness.Network
	ca  *harness.CA
	kc  *harness.Keycloak
}

func newKeycloakWorld(t *testing.T) *kcWorld {
	t.Helper()
	net := harness.NewNetwork(t)
	ca := harness.NewCA(t)
	return &kcWorld{net: net, ca: ca, kc: harness.StartKeycloak(t, net, ca)}
}

func (w *kcWorld) loginWithBrowser(t *testing.T, srv *harness.Server, c *harness.Client, user string) {
	t.Helper()
	ctx := context.Background()
	p := c.Start(ctx, "", "login", "--no-browser", "--callback-port", fmt.Sprint(w.kc.CallbackPort))
	authURL := p.WaitLine(t, authURLLine, loginTimeout)[1]
	if _, err := w.kc.NewBrowser().As(user).SignIn(ctx, authURL); err != nil {
		t.Fatalf("the browser did not reach the loopback callback: %v", err)
	}
	res, err := p.Wait(loginTimeout)
	if err != nil || res.Code != 0 {
		t.Fatalf("sm login exited %d: %v\n%s", res.Code, err, res.Output())
	}
}

// loginWithDeviceCode runs `sm login --device`, approves the code on "another device" and returns
// the verification URL the CLI printed.
func (w *kcWorld) loginWithDeviceCode(t *testing.T, c *harness.Client) string {
	t.Helper()
	ctx := context.Background()
	p := c.Start(ctx, "", "login", "--device")
	uri := p.WaitLine(t, authURLLine, loginTimeout)[1]
	code := p.WaitLine(t, deviceCode, loginTimeout)[1]
	if _, err := w.kc.NewBrowser().ApproveDevice(ctx, uri, code); err != nil {
		t.Fatalf("the device was not approved: %v", err)
	}
	res, err := p.Wait(loginTimeout)
	if err != nil || res.Code != 0 {
		t.Fatalf("sm login --device exited %d: %v\n%s", res.Code, err, res.Output())
	}
	return uri
}

// TestM2_RemoteControlKeycloak
//
// docs/manual-checks/m2-handoff.md §5 with Keycloak as the real OIDC provider (the Dex twin is
// TestM2_RemoteControlOverHTTPS): the first administrator signs in through the browser flow and
// presents the bootstrap code, another person signs in with the device flow, accounts the policy
// refuses are refused, and the server outlives the provider. Keycloak serves every endpoint from
// the issuer's origin, so auth.oidc.allowed_endpoint_origins (§5.4) does not apply.
func TestM2_RemoteControlKeycloak(t *testing.T) {
	ctx := context.Background()
	w := newKeycloakWorld(t)
	srv := harness.StartServer(t, w.net, w.ca, harness.ServerOptions{Mode: harness.Direct, TrustCAs: []*harness.CA{w.ca}})
	srv.WaitReady(ctx)
	code := srv.IssueBootstrapCode(ctx)
	srv.EnableOIDCKeycloak(ctx, w.kc)
	admin := harness.NewClient(t)
	admin.AddProfile(ctx, "ops", srv.URL, srv.CAFile)
	w.loginWithBrowser(t, srv, admin, harness.DexUser)
	admin.Must(ctx, code+"\n", "login", "--bootstrap")

	t.Run("the person who signed in with the browser flow and presented the code is the administrator", func(t *testing.T) {
		me := whoami(t, srv, admin)
		if me.ActorType != domain.ActorHuman || !strings.Contains(strings.Join(me.Roles, ","), "admin") {
			t.Fatalf("who am I = %+v, want a human with the admin role", me)
		}
		operate(t, srv, admin)
	})

	t.Run("the device flow signs in the same person and never shows the client secret", func(t *testing.T) {
		other := harness.NewClient(t)
		other.AddProfile(ctx, "ops", srv.URL, srv.CAFile)
		uri := w.loginWithDeviceCode(t, other)
		if strings.Contains(uri, "client_secret") || strings.Contains(uri, w.kc.Confidential.Secret) {
			t.Fatalf("the verification URL carries the client secret: %s", uri)
		}
		if got, want := whoami(t, srv, other).IdentityID, whoami(t, srv, admin).IdentityID; got != want {
			t.Fatalf("device login identity %s differs from browser login identity %s", got, want)
		}
	})

	t.Run("a person without a role can sign in and can do nothing", func(t *testing.T) {
		laptop := harness.NewClient(t)
		laptop.AddProfile(ctx, "ops", srv.URL, srv.CAFile)
		w.loginWithBrowser(t, srv, laptop, harness.DexOtherUser)
		me := whoami(t, srv, laptop)
		if res := laptop.Run(ctx, "", "backup", "create"); res.Code == 0 {
			t.Fatalf("a person without a role created a backup: %s", res.Output())
		}
		srv.Sm(ctx, "", "admin", "grant", string(me.IdentityID), "admin", "--config", harness.ServerConfig)
		operate(t, srv, laptop)
	})

	t.Run("allowed_domains refuses another domain and an unverified email", func(t *testing.T) {
		w.kc.CreateUser(ctx, t, "guest@elsewhere.test", true)
		w.kc.CreateUser(ctx, t, "unverified@example.com", false)
		for _, user := range []string{"guest@elsewhere.test", "unverified@example.com"} {
			laptop := harness.NewClient(t)
			laptop.AddProfile(ctx, "ops", srv.URL, srv.CAFile)
			p := laptop.Start(ctx, "", "login", "--no-browser", "--callback-port", fmt.Sprint(w.kc.CallbackPort))
			authURL := p.WaitLine(t, authURLLine, loginTimeout)[1]
			_, _ = w.kc.NewBrowser().As(user).SignIn(ctx, authURL) // the callback may well report the refusal
			res, err := p.Wait(loginTimeout)
			if err != nil {
				t.Fatalf("%s: %v", user, err)
			}
			if res.Code == 0 || laptop.StoredToken("ops") != "" {
				t.Fatalf("%s signed in although the policy refuses the account:\n%s", user, res.Output())
			}
		}
	})

	t.Run("the realm's clients: a public client and one created later start a device grant", func(t *testing.T) {
		if got := w.kc.DeviceAuthorization(ctx, t, w.kc.Public); got.UserCode == "" {
			t.Fatal("the public client got no user code")
		}
		later := w.kc.CreateClient(ctx, t, harness.ClientSpec{ID: "later-" + harness.Suffix(), DeviceGrant: true})
		if later.Secret == "" {
			t.Fatal("a confidential client was created without a secret")
		}
		if got := w.kc.DeviceAuthorization(ctx, t, later); got.UserCode == "" {
			t.Fatal("the new client got no user code")
		}
	})

	t.Run("the server and existing sessions outlive the provider; only new logins fail", func(t *testing.T) {
		harness.MustDocker(t, "stop", w.kc.Container.Name)
		srv.WaitReady(ctx)
		whoami(t, srv, admin)
		laptop := harness.NewClient(t)
		laptop.AddProfile(ctx, "ops", srv.URL, srv.CAFile)
		if res := laptop.Run(ctx, "", "login", "--device"); res.Code == 0 {
			t.Fatalf("sm login --device succeeded with the provider stopped:\n%s", res.Output())
		}
	})

	t.Run("no credential is stored or logged in plaintext", func(t *testing.T) {
		harness.AssertNoPlaintext(t, srv.Evidence(ctx), map[string]string{
			"the IdP client secret": w.kc.Confidential.Secret, "the administrator's session": admin.StoredToken("ops"),
		})
	})
}

// TestM2_RealReverseProxy
//
// docs/manual-checks/m2-handoff.md §6 with nginx and with Caddy in front of `--tls proxy`
// (trusted_proxies is the proxy's loopback address). The full remote-control suite also runs
// through both (TestM2_RemoteControlOverHTTPS); this adds the checks that name the proxy: the
// header it drops, the spoofed forwarding header it overwrites, the event stream it must not buffer.
func TestM2_RealReverseProxy(t *testing.T) {
	for _, mode := range []harness.TLSMode{harness.ProxyNginx, harness.ProxyCaddy} {
		t.Run(string(mode), func(t *testing.T) { realProxy(t, mode) })
	}
}

func realProxy(t *testing.T, mode harness.TLSMode) {
	ctx := context.Background()
	ca := harness.NewCA(t)
	srv := harness.StartServer(t, harness.NewNetwork(t), ca, harness.ServerOptions{Mode: mode})
	admin := harness.NewClient(t)
	admin.AddProfile(ctx, "ops", srv.URL, srv.CAFile)
	srv.BootstrapAdmin(ctx, admin, "proxy operator")

	t.Run("sm signs in and operates over the proxy's TLS (6.1)", func(t *testing.T) {
		whoami(t, srv, admin)
		operate(t, srv, admin)
	})

	t.Run("a request the proxy does not mark as https is refused with 400 (6.2)", func(t *testing.T) {
		if got := srv.NotHTTPSStatus(ctx, "/api/v1/me"); got != "400" { // health probes are exempt
			t.Fatalf("status without X-Forwarded-Proto: https = %q, want 400", got)
		}
	})

	t.Run("events arrive through the proxy without buffering delay (6.5)", func(t *testing.T) {
		follow := admin.Start(ctx, "", "events", "--follow", "--json")
		token := regexp.MustCompile(`token`)
		live := false
		for i := 0; i < 10 && !live; i++ {
			admin.Must(ctx, "", "tokens", "create", "--name", fmt.Sprintf("warm-%d", i), "--expires-in", "1d")
			live = follow.TryLine(token, 3*time.Second)
		}
		if !live {
			t.Fatalf("events --follow printed nothing:\n%s", follow.Stderr())
		}
		admin.Must(ctx, "", "tokens", "create", "--name", "prompt", "--expires-in", "1d")
		if !follow.TryLine(regexp.MustCompile(`prompt`), 5*time.Second) {
			t.Fatalf("an event did not arrive within 5s of its cause: the proxy buffers the stream\n%s", follow.Stderr())
		}
	})

	t.Run("a spoofed X-Forwarded-For is overwritten, so the rate limit follows the real peer (6.3, 6.7)", func(t *testing.T) {
		httpc := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: ca.Pool(), MinVersion: tls.VersionTLS12},
		}}
		limited := false
		for i := range 15 {
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/api/v1/auth/bootstrap",
				strings.NewReader(`{"code":"not-a-code","display_name":"x"}`))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Forwarded-For", fmt.Sprintf("203.0.113.%d", i+1)) // a new "client" every time
			resp, err := httpc.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusBadRequest && i == 0 {
				t.Fatalf("the first request was refused with 400, the proxy's forwarding headers were not accepted")
			}
			if resp.StatusCode == http.StatusTooManyRequests {
				if resp.Header.Get("Retry-After") == "" {
					t.Fatal("429 without Retry-After")
				}
				limited = true
				break
			}
		}
		if !limited {
			t.Fatal("15 failed bootstraps with 15 different spoofed addresses were never rate limited")
		}
	})
}

// TestM2_ReloadsCertificateOnSIGHUP
//
// docs/manual-checks/m2-handoff.md §1.5: with `--tls direct`, replacing the certificate and
// sending SIGHUP makes the running server serve the new one, with the same process and without a
// restart.
func TestM2_ReloadsCertificateOnSIGHUP(t *testing.T) {
	ctx := context.Background()
	ca := harness.NewCA(t)
	srv := harness.StartServer(t, harness.NewNetwork(t), ca, harness.ServerOptions{Mode: harness.Direct})
	admin := harness.NewClient(t)
	admin.AddProfile(ctx, "ops", srv.URL, srv.CAFile)
	srv.BootstrapAdmin(ctx, admin, "operator")

	pid := func() string {
		return srv.C.MustExec(ctx, "systemctl", "show", "--property=MainPID", "--value", "supermgmt")
	}
	before, pidBefore := servedSerial(t, srv, ca), pid()

	renewed := ca.Issue(t, []string{"localhost", "sm.test"}, []string{"127.0.0.1"})
	certPath, keyPath := renewed.WriteTo(t, t.TempDir(), "renewed")
	srv.C.CopyRoot(ctx, certPath, "/opt/tls/server.crt")
	srv.C.CopyRoot(ctx, keyPath, "/opt/tls/server.key")
	srv.C.MustExec(ctx, "chmod", "0644", "/opt/tls/server.crt", "/opt/tls/server.key")
	if got := servedSerial(t, srv, ca); got != before {
		t.Fatal("the server served the new certificate before SIGHUP")
	}

	srv.C.MustExec(ctx, "systemctl", "kill", "--signal=HUP", "--kill-whom=main", "supermgmt")
	deadline := harness.Now().Add(30 * time.Second)
	for servedSerial(t, srv, ca) == before {
		if harness.Now().After(deadline) {
			t.Fatalf("the server still serves the old certificate 30s after SIGHUP\n%s",
				srv.C.Exec(ctx, "", "journalctl", "-u", "supermgmt", "--no-pager", "-n", "20").Output())
		}
		time.Sleep(time.Second)
	}
	if got := pid(); got != pidBefore {
		t.Fatalf("the daemon was restarted: main pid %s -> %s", pidBefore, got)
	}
	whoami(t, srv, admin) // the session survives and the new certificate verifies against the CA
}

// servedSerial is the serial number of the certificate the server presents on its published port.
func servedSerial(t *testing.T, srv *harness.Server, ca *harness.CA) string {
	t.Helper()
	conn, err := (&tls.Dialer{Config: &tls.Config{RootCAs: ca.Pool(), ServerName: "localhost", MinVersion: tls.VersionTLS12}}).
		DialContext(context.Background(), "tcp", strings.TrimPrefix(srv.URL, "https://"))
	if err != nil {
		t.Fatalf("dial %s: %v", srv.URL, err)
	}
	defer func() { _ = conn.Close() }()
	return conn.(*tls.Conn).ConnectionState().PeerCertificates[0].SerialNumber.String()
}

// TestM2_FirstSignInWithoutOIDC
//
// docs/manual-checks/m2-handoff.md §2: on a server without OIDC, `sm login --bootstrap` makes the
// person the first administrator. The suspected defect (the CLI sends only the code, the server
// answers `display_name is required`) does not hold in this tree: the CLI asks for the name
// before it spends the code (internal/cli/login.go bootstrapLogin), and where it cannot ask
// (no terminal) it says to use --display-name. Both are pinned here.
func TestM2_FirstSignInWithoutOIDC(t *testing.T) {
	ctx := context.Background()
	srv := harness.StartServer(t, harness.NewNetwork(t), harness.NewCA(t), harness.ServerOptions{Mode: harness.Direct})
	laptop := harness.NewClient(t)
	laptop.AddProfile(ctx, "ops", srv.URL, srv.CAFile)
	code := srv.IssueBootstrapCode(ctx)

	t.Run("without a name and without a terminal the CLI asks for --display-name and keeps the code", func(t *testing.T) {
		res := laptop.Run(ctx, code+"\n", "login", "--bootstrap")
		if res.Code == 0 || !strings.Contains(res.Output(), "--display-name") {
			t.Fatalf("sm login --bootstrap without a name exited %d, want a refusal naming --display-name:\n%s", res.Code, res.Output())
		}
		if laptop.StoredToken("ops") != "" {
			t.Fatal("a session was stored by a refused login")
		}
	})

	t.Run("with a name the person becomes the administrator and a session is stored", func(t *testing.T) {
		laptop.Must(ctx, code+"\n", "login", "--bootstrap", "--display-name", "first admin")
		me := whoami(t, srv, laptop)
		if me.ActorType != domain.ActorHuman || me.DisplayName != "first admin" || !strings.Contains(strings.Join(me.Roles, ","), "admin") {
			t.Fatalf("who am I = %+v, want the human \"first admin\" with the admin role", me)
		}
		operate(t, srv, laptop)
	})
}
