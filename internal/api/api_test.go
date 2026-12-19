package api

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/autarquico/supermgmt/internal/api/wire"
	"github.com/autarquico/supermgmt/internal/app"
	"github.com/autarquico/supermgmt/internal/config"
	"github.com/autarquico/supermgmt/internal/database"
	"github.com/autarquico/supermgmt/internal/domain"
	"github.com/autarquico/supermgmt/internal/policy"
)

func decodeError(t *testing.T, r reply) wire.Error {
	t.Helper()
	var e wire.ErrorEnvelope
	if err := json.Unmarshal(r.Body, &e); err != nil {
		t.Fatalf("not an error envelope: %s", r.Body)
	}
	return e.Error
}

// unkeyedWrites are the writes that take no Idempotency-Key although they are
// not credential-issuing: a scan that changes nothing, and the two that end a
// credential (revoking twice is already a no-op).
var unkeyedWrites = map[string]bool{
	"POST " + wire.PathNodesSSHHostKey: true,
	"POST " + wire.PathLogout:          true,
	"DELETE " + wire.PathToken:         true,
	"POST " + wire.PathOIDCStart:       true,
	"POST " + wire.PathOIDCDevice:      true,
	"POST " + wire.PathProviderRefresh: true,
}

func TestEveryRouteMapsToExactlyOneCatalogActionOrExemption(t *testing.T) {
	h := newHarness(t)
	seen := map[string]bool{}
	for _, rt := range h.server.Routes() {
		key := rt.Method + " " + rt.Pattern
		if seen[key] {
			t.Errorf("%s is registered twice", key)
		}
		seen[key] = true
		_, inCatalog := policy.Lookup(rt.Action)
		exempt := rt.Action == ExemptSelf || rt.Action == ExemptHealth || rt.Action == ExemptAuth
		if inCatalog == exempt { // neither, or (impossibly) both
			t.Errorf("%s maps to %q, which is neither a catalog action nor an exemption", key, rt.Action)
		}
		mutating := rt.Method != http.MethodGet
		wantKey := mutating && !rt.Credential && !unkeyedWrites[key]
		if rt.Keyed != wantKey {
			t.Errorf("%s: keyed = %v, want %v", key, rt.Keyed, wantKey)
		}
	}
}

// auditExempt are the mutating routes that legitimately write no audit event, each with the reason.
// Keep it small: a route that writes nothing and should is a gap, not an exemption.
var auditExempt = map[string]string{}

// auditUndriven are the mutating routes this test cannot drive because no api fixture wires their
// service. They are not exempt: the audit of each is only claimed by the tests of the service itself.
// Listed so that a new route cannot be forgotten, and so that H21 reads them as unchecked here.
var auditUndriven = map[string]string{
	"POST " + wire.PathSSHKeyRotate:    "key management (app.Keys) is wired by the daemon only",
	"POST " + wire.PathSecrets:         "key management (app.Keys) is wired by the daemon only",
	"POST " + wire.PathMasterKeyRotate: "key management (app.Keys) is wired by the daemon only",
	"POST " + wire.PathMasterKeyRetire: "key management (app.Keys) is wired by the daemon only",
	"POST " + wire.PathMasterKeyExport: "key management (app.Keys) is wired by the daemon only",
	"POST " + wire.PathBackups:         "the backup service is wired by the daemon only",
	"POST " + wire.PathEnrollments:     "the join service is a fake in the remote fixture (fakeEnrollments)",
	"POST " + wire.PathEnroll:          "the join service is a fake in the remote fixture (fakeEnrollments)",
	"POST " + wire.PathBootstrap:       "needs a bootstrap code; no api fixture issues one",
	"POST " + wire.PathLogout:          "needs a login session; no api fixture opens one",
	"POST " + wire.PathOIDCStart:       "no api fixture wires an OIDC provider",
	"POST " + wire.PathOIDCExchange:    "no api fixture wires an OIDC provider",
	"POST " + wire.PathOIDCDevice:      "no api fixture wires an OIDC provider",
	"POST " + wire.PathOIDCDevicePoll:  "no api fixture wires an OIDC provider",
}

// auditRequest is the one request of a probe; headers are sent alongside an Idempotency-Key, and
// unkeyed omits the key for the routes that take none.
type auditRequest struct {
	path, body string
	headers    map[string]string
	unkeyed    bool
}

func (r auditRequest) allHeaders() map[string]string {
	headers := map[string]string{}
	if !r.unkeyed {
		headers[wire.HeaderIdempotencyKey] = "audit-probe"
	}
	maps.Copy(headers, r.headers)
	return headers
}

// auditProbe seeds a fresh fixture, sends the one request of a route and returns the answer with the
// database that holds the audit trail. status is what the route must answer; refusal, when set, says
// that the route is audited here only because the fixture makes it refuse, and what refuses it.
type auditProbe struct {
	status  int
	refusal string
	run     func(t *testing.T, method string) (reply, *database.DB)
}

func refused(p auditProbe, why string) auditProbe {
	p.refusal = why
	return p
}

func onHarness(status int, fixture func(*testing.T) *harness, prepare func(h *harness) auditRequest) auditProbe {
	return auditProbe{status: status, run: func(t *testing.T, method string) (reply, *database.DB) {
		h := fixture(t)
		req := prepare(h)
		return h.do(method, req.path, req.body, req.allHeaders()), h.db
	}}
}

func onLocalSocket(status int, prepare func(h *harness) auditRequest) auditProbe {
	return onHarness(status, func(t *testing.T) *harness { return newHarness(t) }, prepare)
}

// onRemote sends the request with the bearer token of a fresh admin.
func onRemote(status int, prepare func(r *remote, admin wire.TokenIssued) auditRequest, opts ...func(*remoteOptions)) auditProbe {
	return auditProbe{status: status, run: func(t *testing.T, method string) (reply, *database.DB) {
		rem := newRemote(t, opts...)
		_, admin := rem.admin()
		req := prepare(rem, admin)
		return rem.request(method, req.path, admin.Value, req.body, headerPairs(req.allHeaders())...), rem.db
	}}
}

// onM5 sends the request on the local socket of the fixture that wires the MCP client service.
func onM5(status int, prepare func(f *m5Fixture) auditRequest) auditProbe {
	return auditProbe{status: status, run: func(t *testing.T, method string) (reply, *database.DB) {
		f := newM5Fixture(t)
		req := prepare(f)
		return f.do(method, req.path, "", req.body, headerPairs(req.allHeaders())...), f.db
	}}
}

func headerPairs(headers map[string]string) []string {
	var pairs []string
	for k, v := range headers {
		pairs = append(pairs, k, v)
	}
	return pairs
}

// eventsOfRequest are the audit events written under the correlation id of a request.
func eventsOfRequest(t *testing.T, db *database.DB, correlation string) []domain.Event {
	t.Helper()
	all, err := database.ListEvents(context.Background(), db.Reader(), 0, 100000)
	must(t, err)
	var mine []domain.Event
	for _, e := range all {
		if e.CorrelationID == correlation {
			mine = append(mine, e)
		}
	}
	return mine
}

// pendingProvider registers the local provider; the job it leaves awaiting approval is a target for
// the plan and job routes.
func (h *harness) pendingProvider() wire.Job {
	h.t.Helper()
	r := h.post(wire.PathProviders, `{"type":"local"}`, "seed")
	return dataOf[struct {
		Pending struct {
			Job wire.Job `json:"job"`
		} `json:"pending"`
	}](h.t, r).Pending.Job
}

// seedService writes a local node with one service on it.
func (h *harness) seedService() (domain.Node, domain.Service) {
	h.t.Helper()
	return seedServiceIn(h.t, h.db, h.ids)
}

func seedServiceIn(t *testing.T, db *database.DB, ids domain.IDGenerator, shape ...func(*domain.Node)) (domain.Node, domain.Service) {
	t.Helper()
	now := domain.SystemClock{}.Now()
	var (
		node domain.Node
		svc  domain.Service
	)
	must(t, db.WithWriteTx(context.Background(), func(ctx context.Context, tx *database.Tx) error {
		provider, err := database.CreateProvider(ctx, tx, domain.Provider{
			ID: ids.NewID(), Type: "local", Name: "local", Origin: domain.ProviderAPI, CreatedAt: now, UpdatedAt: now,
		})
		if err != nil {
			return err
		}
		spec := domain.Node{
			ID: ids.NewID(), ProviderID: provider.ID, NativeID: "local", Name: "local", Kind: "local",
			ManagementState: domain.ManagementManaged, Reachability: domain.ReachabilityUnknown, CreatedAt: now, UpdatedAt: now,
			Endpoint: domain.NodeEndpoint{Host: "node.example.com", Port: 22, User: "supermgmt", AdminUser: "root", HostPublicKey: hostKey(t)},
		}
		for _, f := range shape {
			f(&spec)
		}
		node, err = database.CreateNode(ctx, tx, spec)
		if err != nil {
			return err
		}
		runtime := domain.Runtime{ID: ids.NewID(), NodeID: node.ID, Type: "docker", NativeID: "docker"}
		if err := database.CreateRuntime(ctx, tx, runtime); err != nil {
			return err
		}
		svc, err = database.CreateService(ctx, tx, domain.Service{
			ID: ids.NewID(), RuntimeID: runtime.ID, NodeID: node.ID, NativeID: "c1", Name: "web",
			Kind: string(domain.ServiceDockerContainer), Status: "running", LastSeenAt: &now,
		})
		if err != nil {
			return err
		}
		for _, capability := range []database.NodeCapability{
			{Capability: "node.reboot"},
			{Capability: "node.ssh"},
			{Capability: "service.read"},
			{Capability: "service.start"},
			{Capability: "service.stop"},
			{Capability: "service.restart"},
			{Capability: "node.setup", Metadata: map[string]any{"setup_version": 1, "docker_access": true}},
		} {
			capability.Available, capability.CheckedAt = true, now
			if err := database.SetNodeCapability(ctx, tx, node.ID, capability); err != nil {
				return err
			}
		}
		return nil
	}))
	return node, svc
}

// seedClient writes an approved local MCP client that waits for its token, and returns its id.
func (f *m5Fixture) seedClient() domain.ID {
	f.t.Helper()
	identity := f.ids.NewID()
	client := database.MCPClient{
		ID: f.ids.NewID(), IdentityID: identity, Name: "claude-desktop", Origin: database.MCPOriginLocal,
		State: database.MCPClientPendingToken, RequestedBy: f.admin.ID, ApprovedAt: f.clock.Now(), CreatedAt: f.clock.Now(), UpdatedAt: f.clock.Now(),
	}
	must(f.t, f.db.WithWriteTx(context.Background(), func(ctx context.Context, tx *database.Tx) error {
		err := database.CreateIdentity(ctx, tx, database.Identity{ID: identity, ActorType: domain.ActorMCP, Subject: identity.String(), CreatedAt: f.clock.Now()})
		if err != nil {
			return err
		}
		return database.CreateMCPClient(ctx, tx, client)
	}))
	return client.ID
}

// seedTunnelNode writes a managed node that a committed Cloudflare tunnel carries, and the instance.
func seedTunnelNode(r *remote) domain.Node {
	r.t.Helper()
	node, _ := seedServiceIn(r.t, r.db, r.ids, func(n *domain.Node) {
		n.Endpoint.Transport, n.Endpoint.TunnelHostname = domain.TransportCloudflare, "ssh-local.example.com"
	})
	must(r.t, r.db.WithWriteTx(context.Background(), func(ctx context.Context, tx *database.Tx) error {
		instance := database.Instance{ID: r.ids.NewID(), Name: "test", CreatedAt: r.clock.Now()}
		if err := database.CreateInstance(ctx, tx, instance); err != nil {
			return err
		}
		_, err := database.ImportCommittedTunnelOperation(ctx, tx, database.TunnelOperation{
			ID: r.ids.NewID(), NodeID: node.ID, AccountID: "acct", Zone: "example.com", InstanceID: instance.ID.String(),
			Hostname: "ssh-local.example.com", Objects: database.TunnelObjects{TunnelID: "tunnel"}, CreatedAt: r.clock.Now(),
		})
		return err
	}))
	return node
}

func rebootPlan(node domain.Node) string {
	return `{"action":"node.reboot","targets":[{"type":"node","id":"` + node.ID.String() + `"}]}`
}

// nodeRequest is the request on a seeded node; revision sends the If-Match of the node's revision.
func nodeRequest(pattern, body string, revision bool) func(h *harness) auditRequest {
	return func(h *harness) auditRequest {
		node, _ := h.seedService()
		req := auditRequest{path: wire.Path(pattern, node.ID.String()), body: body}
		if revision {
			req.headers = map[string]string{wire.HeaderIfMatch: strconv.FormatInt(node.SpecRevision, 10)}
		}
		return req
	}
}

// adminsMayRemoveNodes is the built-in policy plus the destructive gate of node.remove for admins, which
// the built-in policy deliberately grants nobody.
func adminsMayRemoveNodes(t *testing.T) *policy.Policy {
	t.Helper()
	p, err := policy.Parse(append(policy.DefaultYAML(), []byte(`  - name: test-destructive
    subjects: ["role:admin"]
    allow: ["node.remove"]
    allow_destructive: true
`)...))
	must(t, err)
	return p
}

func TestEveryMutatingRouteWritesAnAuditEventOrIsExempt(t *testing.T) {
	onJob := func(status int, pattern, body string) auditProbe {
		return onLocalSocket(status, func(h *harness) auditRequest {
			job := h.pendingProvider()
			return auditRequest{path: wire.Path(pattern, job.ID.String()), body: strings.ReplaceAll(body, "HASH", job.PlanHash)}
		})
	}
	// onJobOfAnother is a job that the admin of the request did not start, so that this admin may decide it.
	onJobOfAnother := func(status int, pattern, body string, interrupted bool) auditProbe {
		return onRemote(status, func(r *remote, _ wire.TokenIssued) auditRequest {
			_, starter := r.admin()
			created := r.request(http.MethodPost, wire.PathProviders, starter.Value, `{"type":"local"}`, wire.HeaderIdempotencyKey, "seed")
			job := dataOf[struct {
				Pending struct {
					Job wire.Job `json:"job"`
				} `json:"pending"`
			}](r.t, created).Pending.Job
			if interrupted { // a job that lost its worker, which resolve is for
				must(r.t, r.db.WithWriteTx(context.Background(), func(ctx context.Context, tx *database.Tx) error {
					_, err := tx.ExecContext(ctx, `UPDATE jobs SET state = ? WHERE id = ?`, string(domain.JobInterrupted), job.ID.String())
					return err
				}))
			}
			return auditRequest{path: wire.Path(pattern, job.ID.String()), body: strings.ReplaceAll(body, "HASH", job.PlanHash)}
		})
	}
	onService := func(pattern string) auditProbe {
		return onLocalSocket(http.StatusAccepted, func(h *harness) auditRequest {
			_, svc := h.seedService()
			return auditRequest{path: wire.Path(pattern, svc.ID.String()), body: `{}`}
		})
	}
	onNode := func(status int, pattern, body string, revision bool) auditProbe {
		return onLocalSocket(status, nodeRequest(pattern, body, revision))
	}
	onEnrollment := func(status int, pattern, body string) auditProbe {
		return onLocalSocket(status, func(h *harness) auditRequest {
			key := hostKey(h.t)
			row := h.seedEnrollment("vps1", "scanned", key)
			replaced := strings.NewReplacer("ID", row.ID.String(), "KEY", key).Replace(body)
			return auditRequest{path: wire.Path(pattern, row.Name), body: replaced}
		})
	}
	probes := map[string]auditProbe{
		"POST " + wire.PathMCPClients: onM5(http.StatusAccepted, func(*m5Fixture) auditRequest {
			return auditRequest{path: wire.PathMCPClients, body: `{"name":"claude-desktop","origin":"local"}`}
		}),
		"DELETE " + wire.PathMCPClient: onM5(http.StatusOK, func(f *m5Fixture) auditRequest {
			return auditRequest{path: wire.Path(wire.PathMCPClient, f.seedClient().String())}
		}),
		"POST " + wire.PathMCPClientToken: onM5(http.StatusCreated, func(f *m5Fixture) auditRequest {
			return auditRequest{path: wire.Path(wire.PathMCPClientToken, f.seedClient().String()), body: `{"expires_at":"2027-01-01T00:00:00Z"}`, unkeyed: true}
		}),
		// A route is admitted only on a node a committed Cloudflare tunnel carries, and waits for approval.
		"POST " + wire.PathNodeRoutes: onRemote(http.StatusAccepted, func(r *remote, _ wire.TokenIssued) auditRequest {
			node := seedTunnelNode(r)
			return auditRequest{path: wire.Path(wire.PathNodeRoutes, node.ID.String()), body: `{"hostname":"app.example.com","port":8080}`}
		}, func(o *remoteOptions) { o.cloudflare = &config.Cloudflare{AccountID: "acct", Zone: "example.com"} }),
		"DELETE " + wire.PathNodeRoute: onRemote(http.StatusAccepted, func(r *remote, _ wire.TokenIssued) auditRequest {
			node, _ := seedServiceIn(r.t, r.db, r.ids)
			creator, _ := r.admin()
			must(r.t, r.db.WithWriteTx(context.Background(), func(ctx context.Context, tx *database.Tx) error {
				_, err := database.InsertNodeRoute(ctx, tx, database.NodeRoute{
					ID: r.ids.NewID(), NodeID: node.ID, Hostname: "app.example.com", Port: 8080, Access: "owners",
					AccountID: "acct", Zone: "example.com", InstanceID: "instance", TunnelID: "tunnel", TunnelGeneration: 1,
					CreatedBy: creator, CreatedAt: r.clock.Now(),
				})
				return err
			}))
			return auditRequest{path: wire.Path(wire.PathNodeRoute, node.ID.String(), "app.example.com")}
		}),
		"POST " + wire.PathProviderRefresh: {status: http.StatusOK, run: func(t *testing.T, method string) (reply, *database.DB) {
			pve := newPVEHarness(t, nil)
			path := wire.Path(wire.PathProviderRefresh, pve.provider.ID.String())
			return pve.do(method, path, "", (auditRequest{unkeyed: true}).allHeaders()), pve.db
		}},
		"POST " + wire.PathTokens: onRemote(http.StatusCreated, func(r *remote, _ wire.TokenIssued) auditRequest {
			return auditRequest{path: wire.PathTokens, body: `{"name":"ci","expires_at":"` + r.expiry() + `"}`, unkeyed: true}
		}),
		"DELETE " + wire.PathToken: onRemote(http.StatusOK, func(r *remote, _ wire.TokenIssued) auditRequest {
			_, other := r.admin()
			return auditRequest{path: wire.Path(wire.PathToken, other.Token.ID.String()), unkeyed: true}
		}),
		"POST " + wire.PathIdentityDisable: onRemote(http.StatusOK, func(r *remote, _ wire.TokenIssued) auditRequest {
			other, _ := r.admin()
			return auditRequest{path: wire.Path(wire.PathIdentityDisable, other.String()), body: `{}`}
		}),
		"POST " + wire.PathIdentityEnable: onRemote(http.StatusOK, func(r *remote, admin wire.TokenIssued) auditRequest {
			other, _ := r.admin() // enabling an enabled identity changes nothing and writes nothing, so disable it first
			disabled := r.request(http.MethodPost, wire.Path(wire.PathIdentityDisable, other.String()), admin.Value, `{}`, wire.HeaderIdempotencyKey, "seed")
			if disabled.Status != http.StatusOK {
				r.t.Fatalf("seeding a disabled identity: status %d body %s", disabled.Status, disabled.Body)
			}
			return auditRequest{path: wire.Path(wire.PathIdentityEnable, other.String()), body: `{}`}
		}),
		"POST " + wire.PathServiceStart:   onService(wire.PathServiceStart),
		"POST " + wire.PathServiceStop:    onService(wire.PathServiceStop),
		"POST " + wire.PathServiceRestart: onService(wire.PathServiceRestart),
		"POST " + wire.PathNodeProbe:      onNode(http.StatusAccepted, wire.PathNodeProbe, `{}`, false),
		"PATCH " + wire.PathNode:          onNode(http.StatusOK, wire.PathNode, `{"tags":["edge"]}`, true),
		"DELETE " + wire.PathNode: onHarness(http.StatusAccepted, func(t *testing.T) *harness {
			return newHarness(t, func(o *harnessOptions) { o.policy = adminsMayRemoveNodes(t) })
		}, nodeRequest(wire.PathNode, ``, true)),
		"POST " + wire.PathNodeSessions: onNode(http.StatusCreated, wire.PathNodeSessions, `{"tool":"shell"}`, false),
		"POST " + wire.PathNodeSessionEnd: onLocalSocket(http.StatusOK, func(h *harness) auditRequest {
			node, _ := h.seedService()
			r := h.post(wire.Path(wire.PathNodeSessions, node.ID.String()), `{"tool":"shell"}`, "seed")
			opened := dataOf[wire.SessionOpened](h.t, r)
			return auditRequest{path: wire.Path(wire.PathNodeSessionEnd, node.ID.String(), opened.Session.ID.String()), body: `{"reason":"launch_failed"}`}
		}),
		// A scan that is allowed writes nothing (Inventory.ScanHostKey in internal/app/inventory.go); one policy refuses is audited.
		"POST " + wire.PathNodesSSHHostKey: refused(onHarness(http.StatusForbidden,
			func(t *testing.T) *harness { return newHarness(t, func(o *harnessOptions) { o.roles = nil }) },
			func(*harness) auditRequest {
				return auditRequest{path: wire.PathNodesSSHHostKey, body: `{"host":"node.example.com","port":22}`}
			}), "a caller with no role is refused; an allowed scan writes no event"),
		"POST " + wire.PathNodesSSH: onLocalSocket(http.StatusCreated, func(h *harness) auditRequest {
			return auditRequest{path: wire.PathNodesSSH, body: `{"name":"vps1","host":"node.example.com","port":22,"user":"supermgmt","admin_user":"root","host_public_key":"` + hostKey(h.t) + `","credential_ref":"secret://ssh/default?version=1"}`}
		}),
		"POST " + wire.PathTunnelEnrollments: onLocalSocket(http.StatusCreated, func(h *harness) auditRequest {
			h.ensureInstance()
			return auditRequest{path: wire.PathTunnelEnrollments, body: `{"name":"vps1"}`}
		}),
		"POST " + wire.PathTunnelEnrollmentConfirm: onEnrollment(http.StatusOK, wire.PathTunnelEnrollmentConfirm, `{"enrollment_id":"ID","host_public_key":"KEY"}`),
		"POST " + wire.PathTunnelEnrollmentRefuse: refused(onEnrollment(http.StatusBadGateway, wire.PathTunnelEnrollmentRefuse, `{"enrollment_id":"ID","host_public_key":"KEY"}`),
			"refusing a host key ends the enrollment and answers SSH_HOST_KEY_MISMATCH"),
		"POST " + wire.PathTunnelEnrollmentCancel: onEnrollment(http.StatusOK, wire.PathTunnelEnrollmentCancel, `{}`),
		"POST " + wire.PathProviders: onLocalSocket(http.StatusAccepted, func(*harness) auditRequest {
			return auditRequest{path: wire.PathProviders, body: `{"type":"local"}`}
		}),
		"POST " + wire.PathPlans: onLocalSocket(http.StatusCreated, func(h *harness) auditRequest {
			node, _ := h.seedService()
			return auditRequest{path: wire.PathPlans, body: rebootPlan(node)}
		}),
		"POST " + wire.PathPlanSubmit: onLocalSocket(http.StatusAccepted, func(h *harness) auditRequest {
			node, _ := h.seedService()
			plan := dataOf[wire.CreatedPlan](h.t, h.post(wire.PathPlans, rebootPlan(node), "seed"))
			return auditRequest{path: wire.Path(wire.PathPlanSubmit, plan.PlanID.String()), body: `{"plan_hash":"` + plan.PlanHash + `"}`}
		}),
		"POST " + wire.PathJobApprove: onJobOfAnother(http.StatusOK, wire.PathJobApprove, `{"plan_hash":"HASH"}`, false),
		"POST " + wire.PathJobReject:  onJob(http.StatusOK, wire.PathJobReject, `{"plan_hash":"HASH","reason":"no"}`),
		"POST " + wire.PathJobCancel:  onJob(http.StatusOK, wire.PathJobCancel, `{"plan_hash":"HASH"}`),
		"POST " + wire.PathJobResolve: onJobOfAnother(http.StatusOK, wire.PathJobResolve, `{"plan_hash":"HASH","outcome":"failed","note":"x","assume_quiescent":true}`, true),
	}
	ops := operationsOf(loadSpec(t))
	for _, name := range []struct {
		list string
		keys map[string]string
	}{{"auditExempt", auditExempt}, {"auditUndriven", auditUndriven}} {
		for key := range name.keys {
			if _, ok := ops[key]; !ok || strings.HasPrefix(key, "GET ") {
				t.Errorf("%s names %q, which is not a mutating route of api/openapi.yaml", name.list, key)
			}
		}
	}
	for key := range probes {
		if _, ok := ops[key]; !ok || strings.HasPrefix(key, "GET ") {
			t.Errorf("probes names %q, which is not a mutating route of api/openapi.yaml", key)
		}
	}
	for _, key := range sortedKeys(ops) {
		if strings.HasPrefix(key, "GET ") {
			continue
		}
		t.Run(key, func(t *testing.T) {
			_, exempt := auditExempt[key]
			probe, probed := probes[key]
			why, undriven := auditUndriven[key]
			listed := 0
			for _, in := range []bool{exempt, probed, undriven} {
				if in {
					listed++
				}
			}
			switch {
			case listed > 1:
				t.Fatalf("%s is in more than one of probes, auditExempt and auditUndriven", key)
			case listed == 0:
				t.Fatalf("%s is in none of probes, auditExempt and auditUndriven: add a probe, an exemption with its reason, or an auditUndriven entry", key)
			case exempt:
				return
			case undriven:
				t.Skipf("not driven here: %s", why)
			}
			if (probe.refusal != "") != (probe.status >= 400) {
				t.Fatalf("%s expects %d: a probe expects a 4xx or 5xx exactly when it is marked refused", key, probe.status)
			}
			method, _, _ := strings.Cut(key, " ")
			r, db := probe.run(t, method)
			if r.Status != probe.status {
				t.Fatalf("%s answered %d, want %d: %s", key, r.Status, probe.status, r.Body)
			}
			correlation := r.Header.Get(wire.HeaderCorrelationID)
			if correlation == "" {
				t.Fatalf("%s answered without a correlation id", key)
			}
			if len(eventsOfRequest(t, db, correlation)) == 0 {
				t.Errorf("%s answered %d and wrote no audit event under its correlation id %s: %s", key, r.Status, correlation, r.Body)
			}
		})
	}
}

func TestTheLocalSocketServesTheContract(t *testing.T) {
	h := newHarness(t)
	want := []string{
		"GET " + wire.PathHealthLive, "GET " + wire.PathHealthReady, "GET " + wire.PathMe, "GET " + wire.PathPresence,
		"GET " + wire.PathSSHKey, "POST " + wire.PathPlans, "GET " + wire.PathActions, "GET " + wire.PathPlan, "POST " + wire.PathPlanSubmit, "GET " + wire.PathApprovals,
		"GET " + wire.PathJobs, "GET " + wire.PathJob, "POST " + wire.PathJobApprove, "POST " + wire.PathJobReject,
		"POST " + wire.PathJobCancel, "POST " + wire.PathJobResolve, "GET " + wire.PathProviders, "POST " + wire.PathProviders, "POST " + wire.PathProviderRefresh,
		"GET " + wire.PathNodes, "GET " + wire.PathNode, "POST " + wire.PathNodesSSHHostKey, "POST " + wire.PathNodesSSH,
		"PATCH " + wire.PathNode, "DELETE " + wire.PathNode, "POST " + wire.PathNodeProbe, "GET " + wire.PathNodeServices,
		"GET " + wire.PathNodeConnectInfo, "POST " + wire.PathNodeSessions, "POST " + wire.PathNodeSessionEnd,
		"GET " + wire.PathService, "GET " + wire.PathServiceLogs, "POST " + wire.PathServiceStart,
		"POST " + wire.PathServiceStop, "POST " + wire.PathServiceRestart, "GET " + wire.PathEvents,
		"GET " + wire.PathEventStream,
		"POST " + wire.PathOIDCStart, "POST " + wire.PathOIDCExchange, "POST " + wire.PathOIDCDevice,
		"POST " + wire.PathOIDCDevicePoll, "POST " + wire.PathBootstrap, "POST " + wire.PathLogout,
		"GET " + wire.PathTokens, "POST " + wire.PathTokens, "DELETE " + wire.PathToken,
		"GET " + wire.PathIdentities, "GET " + wire.PathIdentityTokens, "POST " + wire.PathIdentityDisable, "POST " + wire.PathIdentityEnable,
		"POST " + wire.PathSecrets, "POST " + wire.PathMasterKeyRotate, "POST " + wire.PathMasterKeyRetire,
		"POST " + wire.PathMasterKeyExport, "POST " + wire.PathSSHKeyRotate, "GET " + wire.PathMasterKeys, "GET " + wire.PathSecrets,
		"GET " + wire.PathBackups, "POST " + wire.PathBackups, "POST " + wire.PathEnrollments, "POST " + wire.PathEnroll,
		"GET " + wire.PathTunnelEnrollments, "POST " + wire.PathTunnelEnrollments, "GET " + wire.PathTunnelEnrollment,
		"GET " + wire.PathTunnelEnrollmentToken, "POST " + wire.PathTunnelEnrollmentConfirm,
		"POST " + wire.PathTunnelEnrollmentRefuse, "POST " + wire.PathTunnelEnrollmentCancel,
		"GET " + wire.PathApps, "GET " + wire.PathNodeApps, "GET " + wire.PathNodeApp, "GET " + wire.PathNodeAppStats, "GET " + wire.PathNodeAppLogs,
	}
	got := map[string]bool{}
	for _, rt := range h.server.Routes() {
		got[rt.Method+" "+rt.Pattern] = true
	}
	for _, w := range want {
		if !got[w] {
			t.Errorf("route %s is not served", w)
		}
	}
	if len(got) != len(want) {
		t.Errorf("serving %d routes, the contract has %d", len(got), len(want))
	}
}

func TestMeIsTheLocalCallerWithItsLocalSocketCredential(t *testing.T) {
	h := newHarness(t)
	r := h.do(http.MethodGet, wire.PathMe, "", nil)
	var env wire.Envelope[wire.Me]
	if err := json.Unmarshal(r.Body, &env); err != nil || r.Status != http.StatusOK {
		t.Fatalf("status %d body %s", r.Status, r.Body)
	}
	if env.Data.IdentityID != h.caller || env.Data.Credential != "local_socket" || env.Data.Roles[0] != "admin" {
		t.Errorf("me = %+v", env.Data)
	}
	if env.Meta.CorrelationID == "" || r.Header.Get(wire.HeaderCorrelationID) != env.Meta.CorrelationID {
		t.Errorf("correlation id missing or inconsistent: %q vs %q", env.Meta.CorrelationID, r.Header.Get(wire.HeaderCorrelationID))
	}
}

func TestAnyAuthorizationHeaderIsUnauthenticated(t *testing.T) {
	h := newHarness(t)
	for _, path := range []string{wire.PathMe, wire.PathHealthLive, "/nowhere"} {
		r := h.do(http.MethodGet, path, "", map[string]string{wire.HeaderAuthorization: "Bearer x"})
		if r.Status != http.StatusUnauthorized || decodeError(t, r).Code != "UNAUTHENTICATED" {
			t.Errorf("%s: status %d body %s", path, r.Status, r.Body)
		}
	}
}

func TestUnknownRoutesAndVerbsAreNotFound(t *testing.T) {
	h := newHarness(t)
	id := h.ids.NewID().String()
	for _, path := range []string{"/api/v1/nope", "/api/v1/services/" + id + "/actions/delete", "/api/v1/services/" + id + "/actions/"} {
		r := h.post(path, "", "k1")
		if r.Status != http.StatusNotFound || decodeError(t, r).Code != "NOT_FOUND" {
			t.Errorf("%s: status %d body %s", path, r.Status, r.Body)
		}
	}
}

func TestMutationsNeedAnIdempotencyKeyAndAValidBody(t *testing.T) {
	h := newHarness(t)
	cases := []struct {
		name, body, key string
	}{
		{"no key", `{"type":"local"}`, ""},
		{"key with a space", `{"type":"local"}`, "a b"},
		{"empty body", "", "k"},
		{"unknown field", `{"type":"local","x":1}`, "k"},
		{"trailing data", `{"type":"local"} {}`, "k"},
		{"not local", `{"type":"proxmox"}`, "k"},
	}
	for _, c := range cases {
		r := h.post(wire.PathProviders, c.body, c.key)
		if r.Status != http.StatusBadRequest || decodeError(t, r).Code != "INVALID_ARGUMENT" {
			t.Errorf("%s: status %d body %s", c.name, r.Status, r.Body)
		}
	}
}

func TestMalformedPathIDsAreRefusedBeforeAnyService(t *testing.T) {
	h := newHarness(t)
	r := h.do(http.MethodGet, "/api/v1/jobs/not-an-id", "", nil)
	if r.Status != http.StatusBadRequest {
		t.Errorf("status %d body %s", r.Status, r.Body)
	}
}

func TestAReplayedRequestReturnsTheSameBytesAndSaysSo(t *testing.T) {
	h := newHarness(t)
	first := h.post(wire.PathProviders, `{"type":"local"}`, "key-1")
	if first.Status != http.StatusCreated && first.Status != http.StatusAccepted {
		t.Fatalf("first: status %d body %s", first.Status, first.Body)
	}
	if first.Header.Get(wire.HeaderIdempotentReplayed) != "" {
		t.Error("the first execution claims to be a replay")
	}
	second := h.post(wire.PathProviders, `{"type":"local"}`, "key-1")
	if second.Status != first.Status || string(second.Body) != string(first.Body) {
		t.Errorf("replay differs:\n%s\n%s", first.Body, second.Body)
	}
	if second.Header.Get(wire.HeaderIdempotentReplayed) != "true" {
		t.Error("replay lacks Idempotent-Replayed: true")
	}
}

func TestTheSameKeyOnAnotherRequestIsAMismatch(t *testing.T) {
	h := newHarness(t)
	h.post(wire.PathProviders, `{"type":"local"}`, "key-2")
	r := h.post("/api/v1/plans/"+h.ids.NewID().String()+"/submit", `{"plan_hash":"x"}`, "key-2")
	e := decodeError(t, r)
	if r.Status != http.StatusConflict || e.Code != "CONFLICT" || e.Reason() != "IDEMPOTENCY_MISMATCH" {
		t.Errorf("status %d body %s", r.Status, r.Body)
	}
}

func TestACallerWithoutRolesIsDeniedByPolicy(t *testing.T) {
	h := newHarness(t, func(o *harnessOptions) { o.roles = nil })
	for _, path := range []string{wire.PathJobs, wire.PathEvents, wire.PathApprovals, wire.PathSSHKey} {
		r := h.do(http.MethodGet, path, "", nil)
		if r.Status != http.StatusForbidden || decodeError(t, r).Code != "POLICY_DENIED" {
			t.Errorf("%s: status %d body %s", path, r.Status, r.Body)
		}
	}
	// Listings filter to what the caller may read, so they are empty, not denied.
	if r := h.do(http.MethodGet, wire.PathNodes, "", nil); r.Status != http.StatusOK || !strings.Contains(string(r.Body), `"items":[]`) {
		t.Errorf("nodes: status %d body %s", r.Status, r.Body)
	}
	// The caller always sees itself.
	if r := h.do(http.MethodGet, wire.PathMe, "", nil); r.Status != http.StatusOK {
		t.Errorf("me: status %d", r.Status)
	}
}

func TestTheSSHKeyIsThePublicHalfOnly(t *testing.T) {
	h := newHarness(t)
	r := h.do(http.MethodGet, wire.PathSSHKey, "", nil)
	var env wire.Envelope[wire.SSHKey]
	_ = json.Unmarshal(r.Body, &env)
	if r.Status != http.StatusOK || env.Data.Ref != "secret://ssh/default" || env.Data.FingerprintSHA256 != "SHA256:x" {
		t.Errorf("status %d body %s", r.Status, r.Body)
	}
}

func TestInternalFailuresDoNotLeakTheirCause(t *testing.T) {
	err := errors.New("open /var/lib/secret.db: permission denied")
	pub := publicError(err)
	if pub.Code != "INTERNAL" || strings.Contains(pub.Message, "secret.db") {
		t.Errorf("public error = %+v", pub)
	}
}

func TestAConnectionFromAnotherUserIsClosedBeforeAnyRequestIsRead(t *testing.T) {
	other := uint32(os.Getuid()) + 1
	h := newHarness(t, func(o *harnessOptions) { o.uid = &other })
	assertRefused(t, h)
}

func TestAFailedPeerLookupClosesTheConnection(t *testing.T) {
	h := newHarness(t, func(o *harnessOptions) {
		o.peer = func(*net.UnixConn) (uint32, error) { return 0, errors.New("injected lookup failure") }
	})
	assertRefused(t, h)
}

func assertRefused(t *testing.T, h *harness) {
	t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://sm"+wire.PathMe, http.NoBody)
	resp, err := h.http.Do(req)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatalf("the daemon answered a refused peer with status %d", resp.StatusCode)
	}
}

func TestTheSameUserIsAccepted(t *testing.T) {
	h := newHarness(t)
	if r := h.do(http.MethodGet, wire.PathHealthReady, "", nil); r.Status != http.StatusOK {
		t.Errorf("status %d body %s", r.Status, r.Body)
	}
}

type countingResidency struct{ presence, inFlight atomic.Int64 }

func (c *countingResidency) Present() func() {
	c.presence.Add(1)
	return func() { c.presence.Add(-1) }
}

func (c *countingResidency) Begin() func() {
	c.inFlight.Add(1)
	return func() { c.inFlight.Add(-1) }
}

func TestPresenceIsHeldOpenAndCountedUntilTheClientLeaves(t *testing.T) {
	counts := &countingResidency{}
	h := newHarness(t, func(o *harnessOptions) { o.cached = counts })
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://sm"+wire.PathPresence, http.NoBody)
	resp, err := h.http.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("presence: %v", err)
	}
	waitFor(t, func() bool { return counts.presence.Load() == 1 })
	if counts.inFlight.Load() != 0 {
		t.Error("a presence stream counts as in flight")
	}
	cancel()
	_ = resp.Body.Close()
	waitFor(t, func() bool { return counts.presence.Load() == 0 })
}

func TestOneShotRequestsAreCountedWhileTheyRun(t *testing.T) {
	counts := &countingResidency{}
	h := newHarness(t, func(o *harnessOptions) { o.cached = counts })
	h.do(http.MethodGet, wire.PathMe, "", nil)
	if counts.inFlight.Load() != 0 || counts.presence.Load() != 0 {
		t.Errorf("counters did not return to zero: %d %d", counts.inFlight.Load(), counts.presence.Load())
	}
}

func TestShutdownEndsPresenceStreams(t *testing.T) {
	h := newHarness(t)
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://sm"+wire.PathPresence, http.NoBody)
	resp, err := h.http.Do(req)
	must(t, err)
	done := make(chan struct{})
	go func() {
		buf := make([]byte, 1<<10)
		for {
			if _, err := resp.Body.Read(buf); err != nil {
				close(done)
				return
			}
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	must(t, h.server.Shutdown(ctx))
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the presence stream survived shutdown")
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for range 500 {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition not reached")
}

func TestServeAfterShutdownReturnsAndClosesTheListener(t *testing.T) {
	h := newHarness(t)
	must(t, h.server.Shutdown(context.Background()))
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", h.socket+"2")
	must(t, err)
	done := make(chan error, 1)
	go func() { done <- h.server.Serve(l) }()
	select {
	case err := <-done:
		must(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after Shutdown")
	}
	if c, err := (&net.Dialer{}).DialContext(context.Background(), "unix", h.socket+"2"); err == nil {
		_ = c.Close()
		t.Error("the listener is still accepting")
	}
}

func TestASuccessfulCallThatStoredNoRecordIsNeverAnsweredAsSuccess(t *testing.T) {
	h := newHarness(t)
	forgetful := mutation(h.server,
		func(context.Context, app.Caller, input) (app.Submission, error) { return app.Submission{}, nil },
		submitted)
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, wire.PathPlans, strings.NewReader("{}"))
	req.Header.Set(wire.HeaderIdempotencyKey, "k")
	rec := httptest.NewRecorder()
	if err := forgetful(rec, req); err == nil {
		t.Fatal("the request was answered although nothing was stored for its key")
	}
	if rec.Body.Len() != 0 {
		t.Errorf("a body was written: %s", rec.Body.String())
	}
}

func TestReadingAPlanIsAuthorizedAsPlanRead(t *testing.T) {
	missing := "/api/v1/plans/" + domainID()
	admin := newHarness(t)
	if r := admin.do(http.MethodGet, missing, "", nil); r.Status != http.StatusNotFound {
		t.Errorf("admin, unknown plan: status %d body %s", r.Status, r.Body)
	}
	nobody := newHarness(t, func(o *harnessOptions) { o.roles = nil })
	if r := nobody.do(http.MethodGet, missing, "", nil); r.Status != http.StatusForbidden {
		t.Errorf("no roles: status %d body %s", r.Status, r.Body)
	}
}

func domainID() string { return domain.UUIDv7Generator{}.NewID().String() }
