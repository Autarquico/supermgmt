package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"

	smerr "github.com/autarquico/supermgmt/internal/errors"
	"github.com/autarquico/supermgmt/internal/runtimes"
	"github.com/autarquico/supermgmt/internal/runtimes/systemd"
	"github.com/autarquico/supermgmt/internal/transport/ssh"
	"github.com/autarquico/supermgmt/internal/transport/ssh/templates"
)

func leafPEM(cert tls.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}))
}

func poolOf(cas ...pveCA) SystemRoots {
	pool := x509.NewCertPool()
	for _, ca := range cas {
		pool.AddCert(ca.cert)
	}
	return func() (*x509.CertPool, error) { return pool, nil }
}

// servesPublicLeaf puts cert behind the relay and configures it as the host's pveproxy-ssl.pem.
func (ps *proxmoxSetting) servesPublicLeaf(cert tls.Certificate, roots SystemRoots) {
	ps.serve(cert)
	ps.dialer.as("admin").reply(templates.PVEServedCertStep+templates.SudoVariantSuffix, leafPEM(cert))
	ps.handler.roots = roots
}

func (ps *proxmoxSetting) requireNothingRecordedAndNoTokenSent() {
	ps.t.Helper()
	if got := ps.api.authorizations(); len(got) != 0 {
		ps.t.Errorf("a request carried the token: %q", got)
	}
	if _, ok := ps.setupCapability(); ok {
		ps.t.Error("capability recorded")
	}
}

func TestProxmoxSetupOfAnACMEHostRecordsTheSystemTrustAndAuditsIt(t *testing.T) {
	ps := newProxmoxSetting(t, []string{"localhost"})
	public := newPVECA(t)
	ps.servesPublicLeaf(public.issue(t, []string{"pve1.example.com"}), poolOf(public))

	mustf(t, ps.setupProxmox(), "setup --proxmox")

	meta, ok := ps.setupCapability()
	if !ok || meta.ProxmoxState() == nil {
		t.Fatalf("metadata = %+v", meta)
	}
	px := meta.ProxmoxState()
	if px.TLSServerName != "pve1.example.com" || px.TLSTrust != runtimes.TLSTrustSystem || px.CAPEM != ps.ca.pem {
		t.Errorf("recorded name %q trust %q ca kept %v", px.TLSServerName, px.TLSTrust, px.CAPEM == ps.ca.pem)
	}
	if got := ps.api.authorizations(); len(got) != 1 {
		t.Errorf("API requests = %q: want exactly one authenticated GET /version", got)
	}
	completed := ps.events("node.setup.completed")
	if len(completed) != 1 {
		t.Fatalf("completion events = %d", len(completed))
	}
	data, _ := completed[0].Data["proxmox"].(map[string]any)
	if data["tls_server_name"] != "pve1.example.com" || data["tls_trust"] != "system" {
		t.Errorf("audit payload = %v", data)
	}
}

func TestProxmoxSetupWhereTheClusterCAVerifiesNeverTouchesTheSystemRoots(t *testing.T) {
	ps := newProxmoxSetting(t, []string{"localhost"})
	var loads atomic.Int32
	ps.handler.roots = func() (*x509.CertPool, error) { loads.Add(1); return nil, errors.New("must not be read") }

	mustf(t, ps.setupProxmox(), "setup --proxmox")

	px := func() *runtimes.ProxmoxMeta { m, _ := ps.setupCapability(); return m.ProxmoxState() }()
	if px.TLSServerName != "localhost" || px.TLSTrust != runtimes.TLSTrustClusterCA || loads.Load() != 0 {
		t.Errorf("name %q trust %q, system pool loads %d", px.TLSServerName, px.TLSTrust, loads.Load())
	}
	completed := ps.events("node.setup.completed")
	data, _ := completed[0].Data["proxmox"].(map[string]any)
	if data["tls_trust"] != "cluster-ca" {
		t.Errorf("audit payload = %v", data)
	}
}

func TestProxmoxSetupFallsBackWhenTheNameMatchesButTheIssuerIsPublic(t *testing.T) {
	ps := newProxmoxSetting(t, []string{"localhost"})
	public := newPVECA(t)
	ps.servesPublicLeaf(public.issue(t, []string{"pve1"}), poolOf(public)) // names the host's short name

	mustf(t, ps.setupProxmox(), "setup --proxmox")

	m, _ := ps.setupCapability()
	if px := m.ProxmoxState(); px.TLSServerName != "pve1" || px.TLSTrust != runtimes.TLSTrustSystem {
		t.Errorf("name %q trust %q", px.TLSServerName, px.TLSTrust)
	}
}

func TestProxmoxSetupRefusesAPublicLeafThatIsNotTheOneTheHostIsConfiguredWith(t *testing.T) {
	public := newPVECA(t)
	ps := newProxmoxSetting(t, []string{"localhost"})
	served := public.issue(t, []string{"pve1.example.com"})
	ps.servesPublicLeaf(served, poolOf(public))
	ps.dialer.as("admin").reply(templates.PVEServedCertStep+templates.SudoVariantSuffix, leafPEM(public.issue(t, []string{"pve1.example.com"})))

	err := ps.setupProxmox()

	wantError(t, err, smerr.CodeCapabilityUnavailable, "")
	if !strings.Contains(err.Error(), "not the one the host is configured with") {
		t.Errorf("error = %v", err)
	}
	ps.requireNothingRecordedAndNoTokenSent()
}

func TestProxmoxSetupNamesTheServedLeafWhenItIsAnotherHostsThatDoesNotVerify(t *testing.T) {
	public := newPVECA(t)
	ps := newProxmoxSetting(t, []string{"localhost"})
	ps.servesPublicLeaf(public.issue(t, []string{"evil.example.com"}), poolOf(public))
	ps.dialer.as("admin").reply(templates.PVEServedCertStep+templates.SudoVariantSuffix, leafPEM(public.issue(t, []string{"pve1.example.com"})))

	err := ps.setupProxmox()

	wantError(t, err, smerr.CodeCapabilityUnavailable, "")
	if !strings.Contains(err.Error(), "not the one the host is configured with") || !strings.Contains(err.Error(), "evil.example.com") {
		t.Errorf("error = %v", err)
	}
	ps.requireNothingRecordedAndNoTokenSent()
}

func TestProxmoxSetupWithoutAServedFileHasNoSystemFallback(t *testing.T) {
	public := newPVECA(t)
	ps := newProxmoxSetting(t, []string{"localhost"})
	ps.serve(public.issue(t, []string{"pve1", "pve1.example.com"}))
	ps.handler.roots = poolOf(public)
	ps.dialer.as("admin").exit(templates.PVEServedCertStep+templates.SudoVariantSuffix, 3)

	err := ps.setupProxmox()

	wantError(t, err, smerr.CodeCapabilityUnavailable, "")
	if !strings.Contains(err.Error(), "the certificate the API serves is not the host's") || !strings.Contains(err.Error(), "unknown authority") {
		t.Errorf("error = %v", err)
	}
	ps.requireNothingRecordedAndNoTokenSent()
}

func TestProxmoxSetupWithoutAServedFileNamesWhatAClusterCALeafNames(t *testing.T) {
	ps := newProxmoxSetting(t, []string{"renamed.example.com"})

	err := ps.setupProxmox()

	wantError(t, err, smerr.CodeCapabilityUnavailable, "")
	for _, want := range []string{"names none of localhost, 127.0.0.1 or ", "no pveproxy-ssl.pem to vouch for another name", "renamed.example.com"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q: %v", want, err)
		}
	}
	if strings.Contains(err.Error(), "not the one the host is configured with") {
		t.Errorf("error blames the identity: %v", err)
	}
	ps.requireNothingRecordedAndNoTokenSent()
}

func TestProxmoxSetupRefusesALeafSwappedAfterDiscoveryWithoutSendingTheToken(t *testing.T) {
	public := newPVECA(t)
	ps := newProxmoxSetting(t, []string{"localhost"})
	hosts := public.issue(t, []string{"pve1.example.com"})
	ps.servesPublicLeaf(hosts, poolOf(public))
	genuine := ps.api
	other := newPVEAPI(t, public.issue(t, []string{"pve1.example.com"}), func() string { return "unused" })
	// After loading the system roots, discovery makes one handshake per name; the
	// leaf names one, so every relay after that is the proof's.
	var loaded atomic.Bool
	var relaysSinceLoad atomic.Int32
	system := poolOf(public)
	ps.handler.roots = func() (*x509.CertPool, error) {
		loaded.Store(true)
		return system()
	}
	ps.dialer.relay = func(ctx context.Context, target ssh.Target, relay templates.Relay) (net.Conn, error) {
		if loaded.Load() && relaysSinceLoad.Add(1) > 1 {
			return other.relay(ctx, target, relay)
		}
		return genuine.relay(ctx, target, relay)
	}

	err := ps.setupProxmox()

	wantError(t, err, smerr.CodeCapabilityUnavailable, "")
	if relaysSinceLoad.Load() < 2 || !strings.Contains(err.Error(), "not the one expected") {
		t.Errorf("the proof did not refuse the swapped leaf: %v", err)
	}
	if got := other.authorizations(); len(got) != 0 {
		t.Errorf("a request carried the token to the swapped leaf: %q", got)
	}
	ps.requireNothingRecordedAndNoTokenSent()
}

func TestProxmoxSetupWithAServedFileRefusesAClusterSignedLeafThatIsNotIt(t *testing.T) {
	ps := newProxmoxSetting(t, []string{"localhost"})
	ps.dialer.as("admin").reply(templates.PVEServedCertStep+templates.SudoVariantSuffix, leafPEM(ps.ca.issue(t, []string{"localhost"})))

	err := ps.setupProxmox()

	wantError(t, err, smerr.CodeCapabilityUnavailable, "")
	if !strings.Contains(err.Error(), "not the one the host is configured with") {
		t.Errorf("error = %v", err)
	}
	ps.requireNothingRecordedAndNoTokenSent()
}

func TestProxmoxSetupRefusesAClusterSignedLeafSwappedAfterDiscoveryWithoutSendingTheToken(t *testing.T) {
	ps := newProxmoxSetting(t, []string{"localhost"})
	configured := ps.ca.issue(t, []string{"localhost"})
	ps.serve(configured)
	ps.dialer.as("admin").reply(templates.PVEServedCertStep+templates.SudoVariantSuffix, leafPEM(configured))
	genuine := ps.api
	other := newPVEAPI(t, ps.ca.issue(t, []string{"localhost"}), func() string { return "unused" })
	// Discovery wins at localhost with one handshake: every relay after it is the proof's.
	var relays atomic.Int32
	ps.dialer.relay = func(ctx context.Context, target ssh.Target, relay templates.Relay) (net.Conn, error) {
		if relays.Add(1) > 1 {
			return other.relay(ctx, target, relay)
		}
		return genuine.relay(ctx, target, relay)
	}

	err := ps.setupProxmox()

	wantError(t, err, smerr.CodeCapabilityUnavailable, "")
	if relays.Load() < 2 || !strings.Contains(err.Error(), "not the one expected") {
		t.Errorf("the proof did not refuse the swapped leaf: %v", err)
	}
	if got := other.authorizations(); len(got) != 0 {
		t.Errorf("a request carried the token to the swapped leaf: %q", got)
	}
	ps.requireNothingRecordedAndNoTokenSent()
}

func TestProxmoxSetupRefusesALeafNeitherTheClusterCANorTheSystemRootsVerify(t *testing.T) {
	ps := newProxmoxSetting(t, []string{"localhost"})
	private := newPVECA(t)
	ps.servesPublicLeaf(private.issue(t, []string{"pve1.example.com"}, "10.0.0.2"), poolOf(newPVECA(t)))

	err := ps.setupProxmox()

	wantError(t, err, smerr.CodeCapabilityUnavailable, "")
	for _, want := range []string{"pve1.example.com", "10.0.0.2", "neither the cluster CA nor the system roots"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q: %v", want, err)
		}
	}
	if strings.Contains(err.Error(), "ca_file") {
		t.Errorf("error suggests ca_file: %v", err)
	}
	ps.requireNothingRecordedAndNoTokenSent()
}

func TestProxmoxSetupFailsNamingTheCauseWhenTheSystemRootsCannotBeLoaded(t *testing.T) {
	ps := newProxmoxSetting(t, []string{"localhost"})
	public := newPVECA(t)
	ps.servesPublicLeaf(public.issue(t, []string{"pve1.example.com"}), func() (*x509.CertPool, error) { return nil, errors.New("bundle unreadable") })

	err := ps.setupProxmox()

	wantError(t, err, smerr.CodeCapabilityUnavailable, "")
	if !strings.Contains(err.Error(), "bundle unreadable") {
		t.Errorf("error does not name the cause: %v", err)
	}
	ps.requireNothingRecordedAndNoTokenSent()
}

func TestDiscoveryTriesOnlyConcreteDNSNamesInTheOrderTheLeafListsThem(t *testing.T) {
	public := newPVECA(t)
	names := []string{"*.example.com", "-bad.example.com", "a..example.com", "first.example.com", "second.example.com"}
	cert := public.issue(t, names, "10.0.0.2")
	px := systemd.ProxmoxOutcome{CAPEM: newPVECA(t).pem, Hostname: "pve1", ServedLeafPEM: leafPEM(cert)}

	found, err := discoverTLSServerName(t.Context(), presenting(t, cert), poolOf(public), px)

	if err != nil || found.name != "first.example.com" || found.trust != runtimes.TLSTrustSystem {
		t.Errorf("got %q %q, err %v", found.name, found.trust, err)
	}
}

func TestDiscoveryOfALeafWithOnlyAWildcardOrIPsIsRefused(t *testing.T) {
	public := newPVECA(t)
	cert := public.issue(t, []string{"*.example.com"}, "10.0.0.2")
	px := systemd.ProxmoxOutcome{CAPEM: newPVECA(t).pem, Hostname: "pve1", ServedLeafPEM: leafPEM(cert)}

	_, err := discoverTLSServerName(t.Context(), presenting(t, cert), poolOf(public), px)

	wantError(t, err, smerr.CodeCapabilityUnavailable, "")
	if !strings.Contains(err.Error(), "*.example.com") || !strings.Contains(err.Error(), "neither the cluster CA nor the system roots") {
		t.Errorf("error = %v", err)
	}
}

func TestConcreteDNSNamesAreCappedAtMaxSANsShown(t *testing.T) {
	var names []string
	for i := range maxSANsShown + 5 {
		names = append(names, fmt.Sprintf("h%d.example.com", i))
	}
	cert, err := x509.ParseCertificate(newPVECA(t).issue(t, names).Certificate[0])
	mustf(t, err, "parse")

	got := concreteDNSNames(cert)

	if len(got) != maxSANsShown {
		t.Fatalf("got %d names, want %d", len(got), maxSANsShown)
	}
	if got[0] != "h0.example.com" {
		t.Errorf("first name %q", got[0])
	}
}

func TestDiscoveryStopsOnAHandshakeThatNeverReachedTheCertificate(t *testing.T) {
	public := newPVECA(t)
	dial := func(context.Context) (net.Conn, error) { return nil, errors.New("relay down") }

	_, err := discoverTLSServerName(t.Context(), dial, poolOf(public), systemd.ProxmoxOutcome{CAPEM: public.pem, Hostname: "pve1"})

	if err == nil || !strings.Contains(err.Error(), "relay down") {
		t.Errorf("err = %v", err)
	}
}

func TestAPlainSetupRerunKeepsTheSystemTrust(t *testing.T) {
	ps := newProxmoxSetting(t, []string{"localhost"})
	public := newPVECA(t)
	ps.servesPublicLeaf(public.issue(t, []string{"pve1.example.com"}), poolOf(public))
	mustf(t, ps.setupProxmox(), "setup --proxmox")

	ps.setupPlan(defaultSetup())
	mustf(t, ps.run(), "plain rerun")

	meta, _ := ps.setupCapability()
	px := meta.ProxmoxState()
	if px == nil || px.TLSTrust != runtimes.TLSTrustSystem || px.TLSServerName != "pve1.example.com" {
		t.Errorf("proxmox state after the rerun = %+v", px)
	}
}
