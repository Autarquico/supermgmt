package app

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/autarquico/supermgmt/internal/audit"
	"github.com/autarquico/supermgmt/internal/database"
	"github.com/autarquico/supermgmt/internal/domain"
	smerr "github.com/autarquico/supermgmt/internal/errors"
	"github.com/autarquico/supermgmt/internal/jobs"
	"github.com/autarquico/supermgmt/internal/providers/proxmox"
	"github.com/autarquico/supermgmt/internal/runtimes"
	"github.com/autarquico/supermgmt/internal/runtimes/systemd"
	"github.com/autarquico/supermgmt/internal/secrets"
	"github.com/autarquico/supermgmt/internal/textsafe"
)

// The event names describe a token; they are not credentials.
//
//nolint:gosec // G101: event names, not credentials
const (
	eventProxmoxTokenCreated = "node.proxmox.token_created"
	eventProxmoxTokenDeleted = "node.proxmox.token_deleted"

	// proxmoxProofTimeout bounds the whole proof: the handshake and the GET /version.
	proxmoxProofTimeout = time.Minute
	maxSANsShown        = 20
)

var proxmoxSecretNodePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

// proxmoxSecretName is where the node's PVE token lives in the secret store.
// The store only has lower-case names, so a node name that is not would share a
// slot with another one; it is refused instead.
func proxmoxSecretName(node string) (string, error) {
	if !proxmoxSecretNodePattern.MatchString(node) {
		return "", smerr.New(smerr.CodeInvalidArgument, "", "--proxmox needs a node name of lower-case letters, digits and dashes: its token is stored as secret://proxmox/<node>")
	}
	return "proxmox/" + node, nil
}

// proxmoxParams builds the Proxmox step of node.setup: the token's secret goes
// to the store the moment pveum prints it, and both the creation and the deletion
// of a token are audited by its public id.
func (h setupHandler) proxmoxParams(ctx context.Context, lease jobs.Lease, job jobs.Job, node domain.Node, instanceID string) (*systemd.ProxmoxParams, error) {
	if h.secrets == nil {
		return nil, smerr.New(smerr.CodeCapabilityUnavailable, "", "no secret store is configured for --proxmox")
	}
	name, err := proxmoxSecretName(node.Name)
	if err != nil {
		return nil, err
	}
	stored, err := h.tokenStored(ctx, name)
	if err != nil {
		return nil, err
	}
	ownedRoles, err := roleJournal(ctx, h.cfg.DB.Reader(), node.ID)
	if err != nil {
		return nil, err
	}
	return &systemd.ProxmoxParams{
		InstanceID: instanceID, TokenStored: stored, OwnedRoles: ownedRoles,
		StoreToken: func(ctx context.Context, tokenID string, secret audit.Secret) error {
			value := audit.Secret(tokenID + "=" + secret.Reveal())
			if _, err := h.secrets.Put(ctx, name, value, map[string]any{"node": node.Name, "pve_id": tokenID}); err != nil {
				return err
			}
			return h.tokenEvent(ctx, lease, job, node, eventProxmoxTokenCreated, tokenID)
		},
		TokenRemoved: func(ctx context.Context, tokenID string) error {
			return h.tokenEvent(ctx, lease, job, node, eventProxmoxTokenDeleted, tokenID)
		},
		RoleOwned: func(ctx context.Context, role string) error {
			return h.journalRole(ctx, lease, node, role)
		},
	}, nil
}

// roleJournal is the roles setup journaled as created on the node; none when
// no row exists.
func roleJournal(ctx context.Context, q database.Querier, node domain.ID) ([]string, error) {
	c, err := database.GetNodeCapability(ctx, q, node, capabilityProxmoxRoles)
	if smerr.CodeOf(err) == smerr.CodeNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	raw, _ := c.Metadata["roles"].([]any)
	roles := make([]string, 0, len(raw))
	for _, r := range raw {
		name, ok := r.(string)
		if !ok {
			return nil, smerr.New(smerr.CodeInternal, "", "the Proxmox role journal is malformed")
		}
		roles = append(roles, name)
	}
	return roles, nil
}

// journalRole adds role to the node's journal, fenced by the job's lease. It
// runs before the role is created, so a run that fails afterwards still owns it.
func (h setupHandler) journalRole(ctx context.Context, lease jobs.Lease, node domain.Node, role string) error {
	return h.write(ctx, func(ctx context.Context, tx *database.Tx) error {
		if err := lease.Fence(ctx, tx); err != nil {
			return err
		}
		roles, err := roleJournal(ctx, tx, node.ID)
		if err != nil {
			return err
		}
		roles = slices.Compact(slices.Sorted(slices.Values(append(roles, role))))
		return database.SetNodeCapability(ctx, tx, node.ID, database.NodeCapability{
			Capability: capabilityProxmoxRoles, Available: true,
			Metadata: map[string]any{"roles": roles}, CheckedAt: h.cfg.Clock.Now(),
		})
	})
}

func (h setupHandler) tokenStored(ctx context.Context, name string) (bool, error) {
	_, err := h.secrets.Get(ctx, secrets.Ref{Name: name})
	switch {
	case err == nil:
		return true, nil
	case smerr.CodeOf(err) == smerr.CodeNotFound:
		return false, nil
	}
	return false, fmt.Errorf("look up the stored Proxmox token: %w", err)
}

// tokenEvent audits a token creation or deletion, fenced by the job's lease.
// Only the public token id is recorded.
func (h setupHandler) tokenEvent(ctx context.Context, lease jobs.Lease, job jobs.Job, node domain.Node, action, tokenID string) error {
	return h.write(ctx, func(ctx context.Context, tx *database.Tx) error {
		if err := lease.Fence(ctx, tx); err != nil {
			return err
		}
		actor, err := loadActor(ctx, tx, job.ActorID, credentialOf(job))
		if err != nil {
			return err
		}
		return h.emit(ctx, tx, actor, action, nodeRef(node.ID), domain.ResultSucceeded, map[string]any{
			"pve_id": tokenID, "job_id": job.ID.String(),
		})
	})
}

// proxmoxMeta is the Proxmox state setup records: with --proxmox the one just
// proven, otherwise what the node already had (a setup without the option keeps
// it, like the tunnel).
func (h setupHandler) proxmoxMeta(ctx context.Context, node domain.Node, req setupRequest, id secrets.Identity, outcome systemd.SetupOutcome) (*runtimes.ProxmoxMeta, error) {
	if !req.Proxmox {
		previous, err := loadSetup(ctx, h.cfg.DB.Reader(), node.ID)
		if err != nil || previous == nil {
			return nil, err
		}
		return previous.ProxmoxState(), nil
	}
	if outcome.Proxmox == nil {
		return nil, smerr.New(smerr.CodeInternal, "", "node.setup --proxmox returned no Proxmox outcome")
	}
	ctx, cancel := context.WithTimeout(ctx, proxmoxProofTimeout)
	defer cancel()
	name, err := proxmoxSecretName(node.Name)
	if err != nil {
		return nil, err
	}
	px := *outcome.Proxmox
	credentialRef := pinnedIdentityRef(id)
	dial := func(ctx context.Context) (net.Conn, error) {
		return h.conn.OpenRelay(ctx, node, credentialRef, px.SocatPath)
	}
	found, err := discoverTLSServerName(ctx, dial, h.roots, px)
	if err != nil {
		return nil, err
	}
	if err := h.proveAPI(ctx, dial, name, px, found); err != nil {
		return nil, err
	}
	return &runtimes.ProxmoxMeta{
		CAPEM: px.CAPEM, TokenRef: "secret://" + name, TokenID: px.TokenID, TLSServerName: found.name, TLSTrust: found.trust,
		RelayPath: px.SocatPath, InstalledAt: h.cfg.Clock.Now(),
	}, nil
}

// proveAPI sends one authenticated GET /version with the stored token over a
// relay, verified against the discovered name and the trust discovery used: the
// cluster CA, or the system pool it loaded (non-nil). When the host has a
// pveproxy-ssl.pem the leaf must also be that very file, whichever trust won.
// Nothing carrying the token has been sent before this.
func (h setupHandler) proveAPI(ctx context.Context, dial func(context.Context) (net.Conn, error), secretName string, px systemd.ProxmoxOutcome, found discoveredTLS) error {
	token, err := h.secrets.Get(ctx, secrets.Ref{Name: secretName})
	if err != nil {
		return fmt.Errorf("read the stored Proxmox token: %w", err)
	}
	opts := []proxmox.Option{proxmox.WithDialer(dial), proxmox.WithServerName(found.name)}
	trustedCA := []byte(px.CAPEM)
	if found.systemPool != nil {
		trustedCA = nil
		opts = append(opts, proxmox.WithSystemRoots(found.systemPool))
	}
	if px.ServedLeafPEM != "" {
		opts = append(opts, proxmox.WithExpectedLeaf(servedLeafDER(px.ServedLeafPEM)))
	}
	client, err := proxmox.New("", trustedCA, token, opts...)
	if err != nil {
		return smerr.New(smerr.CodeCapabilityUnavailable, "", "cannot build the Proxmox client: "+textsafe.Line(err.Error()))
	}
	if closer, ok := client.(proxmox.IdleCloser); ok {
		defer closer.CloseIdle()
	}
	if _, err := client.Version(ctx); err != nil {
		return smerr.New(smerr.CodeCapabilityUnavailable, "",
			"the Proxmox API did not answer an authenticated GET /version through the relay: "+textsafe.Line(err.Error()))
	}
	return nil
}

// discoveredTLS is what discovery settles: the name, the trust, and the system
// pool that verified it (nil for the cluster CA).
type discoveredTLS struct {
	name       string
	trust      runtimes.TLSTrust
	systemPool *x509.CertPool
}

// discoverTLSServerName picks the name and the trust the API certificate is
// verified with, one handshake per candidate over its own relay. The cluster CA
// goes first, for localhost, 127.0.0.1 and the host name. An unknown authority
// holds for every name, so it ends the candidates; a certificate that fails
// verification there falls back to the system roots, but only when the host
// serves a configured certificate (pveproxy-ssl.pem). With that file every
// handshake, the cluster CA's included, also requires the leaf served to be that
// very file, so the peer never chooses its own identity. Without that file
// pveproxy serves the cluster certificate and there is no fallback: names that
// all mismatch give the precise names error, a chain the cluster CA rejects
// says the certificate is not the host's. Any other failure, a relay or a handshake that did not
// get as far as verifying, stops. The handshakes carry no credential.
func discoverTLSServerName(ctx context.Context, dial func(context.Context) (net.Conn, error), roots SystemRoots, px systemd.ProxmoxOutcome) (discoveredTLS, error) {
	clusterCA := x509.NewCertPool()
	if !clusterCA.AppendCertsFromPEM([]byte(px.CAPEM)) {
		return discoveredTLS{}, smerr.New(smerr.CodeInternal, "", "the recorded CA is not PEM")
	}
	var configured *x509.Certificate
	if px.ServedLeafPEM != "" {
		var err error
		if configured, err = x509.ParseCertificate(servedLeafDER(px.ServedLeafPEM)); err != nil {
			return discoveredTLS{}, smerr.New(smerr.CodeCapabilityUnavailable, "", "the host's pveproxy-ssl.pem holds no readable certificate")
		}
	}
	var wrongName x509.HostnameError
	var chainErr error
	for _, candidate := range []string{"localhost", "127.0.0.1", px.Hostname} {
		err := pinnedHandshake(ctx, dial, &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: clusterCA, ServerName: candidate}, configured)
		if err == nil {
			return discoveredTLS{name: candidate, trust: runtimes.TLSTrustClusterCA}, nil
		}
		if !isVerificationFailure(err) {
			return discoveredTLS{}, err
		}
		if !errors.As(err, &wrongName) {
			chainErr = err
			break
		}
	}
	if configured == nil {
		if chainErr != nil {
			return discoveredTLS{}, smerr.New(smerr.CodeCapabilityUnavailable, "",
				"the certificate the API serves is not the host's: the cluster CA does not verify it and the host has no pveproxy-ssl.pem to vouch for another ("+textsafe.Line(chainErr.Error())+")")
		}
		return discoveredTLS{}, smerr.New(smerr.CodeCapabilityUnavailable, "",
			fmt.Sprintf("the Proxmox API certificate names none of localhost, 127.0.0.1 or %s, and the host has no pveproxy-ssl.pem to vouch for another name; it names: %s",
				textsafe.Line(px.Hostname), namesOf(wrongName.Certificate)))
	}
	name, pool, err := discoverSystemTrustedName(ctx, dial, roots, configured)
	if err != nil {
		return discoveredTLS{}, err
	}
	return discoveredTLS{name: name, trust: runtimes.TLSTrustSystem, systemPool: pool}, nil
}

// discoverSystemTrustedName is the fallback: the first concrete DNS name of the
// host's configured leaf for which the API's chain verifies against the system
// roots and the leaf served is that very certificate, with the pool that
// verified it. The names come from the file read over the pinned connection,
// never from the peer; each is one fully verified handshake.
func discoverSystemTrustedName(ctx context.Context, dial func(context.Context) (net.Conn, error), roots SystemRoots, configured *x509.Certificate) (string, *x509.CertPool, error) {
	pool, err := roots.Load()
	if err != nil {
		return "", nil, err
	}
	for _, name := range concreteDNSNames(configured) {
		err := pinnedHandshake(ctx, dial, &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, ServerName: name}, configured)
		if err == nil {
			return name, pool, nil
		}
		if !isVerificationFailure(err) {
			return "", nil, err
		}
	}
	return "", nil, smerr.New(smerr.CodeCapabilityUnavailable, "",
		"neither the cluster CA nor the system roots verify the Proxmox API certificate; it names: "+namesOf(configured))
}

// pinnedHandshake is handshake that, given the host's configured leaf, also
// requires the leaf served to be it: verified or refused, any other leaf ends
// discovery naming what was served. Without a configured leaf it is handshake.
func pinnedHandshake(ctx context.Context, dial func(context.Context) (net.Conn, error), config *tls.Config, configured *x509.Certificate) error {
	if configured == nil {
		return handshake(ctx, dial, config)
	}
	var other *x509.Certificate
	config.VerifyConnection = func(state tls.ConnectionState) error {
		// A verified client handshake always carries the peer's leaf.
		if leaf := state.PeerCertificates[0]; !bytes.Equal(leaf.Raw, configured.Raw) {
			other = leaf
			return errNotConfiguredLeaf
		}
		return nil
	}
	err := handshake(ctx, dial, config)
	if other == nil {
		other = refusedLeaf(err)
	}
	if other != nil && !bytes.Equal(other.Raw, configured.Raw) {
		return smerr.New(smerr.CodeCapabilityUnavailable, "",
			"the certificate the API serves is not the one the host is configured with; it names: "+namesOf(other))
	}
	return err
}

// refusedLeaf is the leaf a failed verification refused, nil for any other error.
func refusedLeaf(err error) *x509.Certificate {
	var failure *tls.CertificateVerificationError
	if errors.As(err, &failure) && len(failure.UnverifiedCertificates) > 0 {
		return failure.UnverifiedCertificates[0]
	}
	return nil
}

// errNotConfiguredLeaf ends a handshake whose verified leaf is not the host's file.
var errNotConfiguredLeaf = errors.New("the served leaf is not the host's pveproxy-ssl.pem")

// servedLeafDER is the DER of the certificate in servedPEM, nil when it holds none.
func servedLeafDER(servedPEM string) []byte {
	block, _ := pem.Decode([]byte(servedPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil
	}
	return block.Bytes
}

// concreteDNSNames are the leaf's DNS names in its order that a client can
// connect to: valid host names, no wildcards, no IP literals; at most maxSANsShown.
func concreteDNSNames(leaf *x509.Certificate) []string {
	var names []string
	for _, n := range leaf.DNSNames {
		if len(names) == maxSANsShown {
			break
		}
		if isConcreteHostName(n) {
			names = append(names, n)
		}
	}
	return names
}

func isConcreteHostName(n string) bool {
	if n == "" || len(n) > 253 || net.ParseIP(n) != nil {
		return false
	}
	for _, label := range strings.Split(n, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		if strings.IndexFunc(label, notLDH) >= 0 {
			return false
		}
	}
	return true
}

// notLDH is true for a rune outside letters, digits and the hyphen.
func notLDH(r rune) bool {
	return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-'
}

// handshake runs one TLS handshake over a fresh relay and closes it. A
// verification failure comes back as the TLS error itself, anything else typed.
func handshake(ctx context.Context, dial func(context.Context) (net.Conn, error), config *tls.Config) error {
	conn, err := dial(ctx)
	if err != nil {
		return fmt.Errorf("open the Proxmox relay: %w", err)
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	err = tls.Client(conn, config).HandshakeContext(ctx)
	if err == nil || isVerificationFailure(err) {
		return err
	}
	return smerr.New(smerr.CodeCapabilityUnavailable, "",
		"the TLS handshake with the Proxmox API failed: "+textsafe.Line(err.Error()))
}

// isVerificationFailure is true when the handshake reached the peer's
// certificate and refused it: wrong name, unknown authority, invalid chain.
func isVerificationFailure(err error) bool {
	var failure *tls.CertificateVerificationError
	return errors.As(err, &failure)
}

// namesOf lists a certificate's subject alternative names for a message.
func namesOf(leaf *x509.Certificate) string {
	var names []string
	names = append(names, leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		names = append(names, ip.String())
	}
	if len(names) == 0 {
		return "no names"
	}
	if len(names) > maxSANsShown {
		names = append(names[:maxSANsShown], "...")
	}
	for i, n := range names {
		names[i] = textsafe.Line(n)
	}
	return strings.Join(names, ", ")
}
