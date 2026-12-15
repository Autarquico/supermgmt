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
	"POST " + wire.PathNodeRoutes:      "node routes are wired in the remote and m5 fixtures, which have no node seed",
	"DELETE " + wire.PathNodeRoute:     "node routes are wired in the remote and m5 fixtures, which have no node seed",
	"POST " + wire.PathMCPClients:      "MCP clients are wired in the m5 fixture only",
	"DELETE " + wire.PathMCPClient:     "MCP clients are wired in the m5 fixture only",
	"POST " + wire.PathMCPClientToken:  "MCP clients are wired in the m5 fixture only",
}

// auditRequest is the one request of a probe; headers are added to the Idempotency-Key unless the
// route issues a credential and so takes none.
type auditRequest struct {
	path, body string
	headers    map[string]string
	unkeyed    bool
}

// auditProbe seeds a fresh fixture, outside the count, and returns the request that makes the route
// succeed or be refused. prepare runs on the local-socket harness (fixture overrides it); remote runs
// on the HTTPS fixture with an admin bearer token.
type auditProbe struct {
	fixture func(t *testing.T) *harness // nil: newHarness with an admin caller
	prepare func(h *harness) auditRequest
	remote  func(r *remote, admin wire.TokenIssued) auditRequest
}

func (p auditProbe) harness(t *testing.T) *harness {
	if p.fixture != nil {
		return p.fixture(t)
	}
	return newHarness(t)
}

func countEvents(t *testing.T, db *database.DB) int {
	t.Helper()
	events, err := database.ListEvents(context.Background(), db.Reader(), 0, 100000)
	must(t, err)
	return len(events)
}

// eventCount is the number of audit events written so far.
func (h *harness) eventCount() int { return countEvents(h.t, h.db) }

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
	now := domain.SystemClock{}.Now()
	var (
		node domain.Node
		svc  domain.Service
	)
	must(h.t, h.db.WithWriteTx(context.Background(), func(ctx context.Context, tx *database.Tx) error {
		provider, err := database.CreateProvider(ctx, tx, domain.Provider{
			ID: h.ids.NewID(), Type: "local", Name: "local", Origin: domain.ProviderAPI, CreatedAt: now, UpdatedAt: now,
		})
		if err != nil {
			return err
		}
		node, err = database.CreateNode(ctx, tx, domain.Node{
			ID: h.ids.NewID(), ProviderID: provider.ID, NativeID: "local", Name: "local", Kind: "local",
			ManagementState: domain.ManagementManaged, Reachability: domain.ReachabilityUnknown, CreatedAt: now, UpdatedAt: now,
			Endpoint: domain.NodeEndpoint{Host: "node.example.com", Port: 22, User: "supermgmt", AdminUser: "root", HostPublicKey: hostKey(h.t)},
		})
		if err != nil {
			return err
		}
		runtime := domain.Runtime{ID: h.ids.NewID(), NodeID: node.ID, Type: "docker", NativeID: "docker"}
		if err := database.CreateRuntime(ctx, tx, runtime); err != nil {
			return err
		}
		svc, err = database.CreateService(ctx, tx, domain.Service{
			ID: h.ids.NewID(), RuntimeID: runtime.ID, NodeID: node.ID, NativeID: "c1", Name: "web",
			Kind: string(domain.ServiceDockerContainer), Status: "running", LastSeenAt: &now,
		})
		if err != nil {
			return err
		}
		for _, capability := range []string{"node.reboot", "node.ssh"} {
			err := database.SetNodeCapability(ctx, tx, node.ID, database.NodeCapability{Capability: capability, Available: true, CheckedAt: now})
			if err != nil {
				return err
			}
		}
		return nil
	}))
	return node, svc
}

func rebootPlan(node domain.Node) string {
	return `{"action":"node.reboot","targets":[{"type":"node","id":"` + node.ID.String() + `"}]}`
}

func TestEveryMutatingRouteWritesAnAuditEventOrIsExempt(t *testing.T) {
	onJob := func(pattern, body string) auditProbe {
		return auditProbe{prepare: func(h *harness) auditRequest {
			job := h.pendingProvider()
			return auditRequest{path: wire.Path(pattern, job.ID.String()), body: strings.ReplaceAll(body, "HASH", job.PlanHash)}
		}}
	}
	onService := func(pattern string) auditProbe {
		return auditProbe{prepare: func(h *harness) auditRequest {
			_, svc := h.seedService()
			return auditRequest{path: wire.Path(pattern, svc.ID.String()), body: `{}`}
		}}
	}
	onNode := func(pattern, body string, revision bool) auditProbe {
		return auditProbe{prepare: func(h *harness) auditRequest {
			node, _ := h.seedService()
			req := auditRequest{path: wire.Path(pattern, node.ID.String()), body: body}
			if revision {
				req.headers = map[string]string{wire.HeaderIfMatch: strconv.FormatInt(node.SpecRevision, 10)}
			}
			return req
		}}
	}
	onEnrollment := func(pattern, body string) auditProbe {
		return auditProbe{prepare: func(h *harness) auditRequest {
			key := hostKey(h.t)
			row := h.seedEnrollment("vps1", "scanned", key)
			body = strings.NewReplacer("ID", row.ID.String(), "KEY", key).Replace(body)
			return auditRequest{path: wire.Path(pattern, row.Name), body: body}
		}}
	}
	noRoles := func(t *testing.T) *harness { return newHarness(t, func(o *harnessOptions) { o.roles = nil }) }
	var pve *pveHarness
	probes := map[string]auditProbe{
		"POST " + wire.PathProviderRefresh: {
			fixture: func(t *testing.T) *harness { pve = newPVEHarness(t, nil); return pve.harness },
			prepare: func(*harness) auditRequest {
				return auditRequest{path: wire.Path(wire.PathProviderRefresh, pve.provider.ID.String()), unkeyed: true}
			},
		},
		"POST " + wire.PathTokens: {remote: func(r *remote, _ wire.TokenIssued) auditRequest {
			return auditRequest{path: wire.PathTokens, body: `{"name":"ci","expires_at":"` + r.expiry() + `"}`, unkeyed: true}
		}},
		"DELETE " + wire.PathToken: {remote: func(r *remote, _ wire.TokenIssued) auditRequest {
			_, other := r.admin()
			return auditRequest{path: wire.Path(wire.PathToken, other.Token.ID.String()), unkeyed: true}
		}},
		"POST " + wire.PathIdentityDisable: {remote: func(r *remote, _ wire.TokenIssued) auditRequest {
			other, _ := r.admin()
			return auditRequest{path: wire.Path(wire.PathIdentityDisable, other.String()), body: `{}`}
		}},
		"POST " + wire.PathIdentityEnable: {remote: func(r *remote, admin wire.TokenIssued) auditRequest {
			other, _ := r.admin() // enabling an enabled identity changes nothing and writes nothing, so disable it first
			disabled := r.request(http.MethodPost, wire.Path(wire.PathIdentityDisable, other.String()), admin.Value, `{}`, wire.HeaderIdempotencyKey, "seed")
			if disabled.Status != http.StatusOK {
				r.t.Fatalf("seeding a disabled identity: status %d body %s", disabled.Status, disabled.Body)
			}
			return auditRequest{path: wire.Path(wire.PathIdentityEnable, other.String()), body: `{}`}
		}},
		"POST " + wire.PathServiceStart:   onService(wire.PathServiceStart),
		"POST " + wire.PathServiceStop:    onService(wire.PathServiceStop),
		"POST " + wire.PathServiceRestart: onService(wire.PathServiceRestart),
		"POST " + wire.PathNodeProbe:      onNode(wire.PathNodeProbe, `{}`, false),
		"PATCH " + wire.PathNode:          onNode(wire.PathNode, `{"tags":["edge"]}`, true),
		"DELETE " + wire.PathNode:         onNode(wire.PathNode, ``, true),
		"POST " + wire.PathNodeSessions:   onNode(wire.PathNodeSessions, `{"tool":"shell"}`, false),
		"POST " + wire.PathNodeSessionEnd: {prepare: func(h *harness) auditRequest {
			node, _ := h.seedService()
			r := h.post(wire.Path(wire.PathNodeSessions, node.ID.String()), `{"tool":"shell"}`, "seed")
			opened := dataOf[wire.SessionOpened](h.t, r)
			return auditRequest{path: wire.Path(wire.PathNodeSessionEnd, node.ID.String(), opened.Session.ID.String()), body: `{"reason":"launch_failed"}`}
		}},
		// A scan that is allowed writes nothing (Inventory.ScanHostKey in internal/app/inventory.go); one policy refuses is audited.
		"POST " + wire.PathNodesSSHHostKey: {fixture: noRoles, prepare: func(*harness) auditRequest {
			return auditRequest{path: wire.PathNodesSSHHostKey, body: `{"host":"node.example.com","port":22}`}
		}},
		"POST " + wire.PathNodesSSH: {prepare: func(h *harness) auditRequest {
			return auditRequest{path: wire.PathNodesSSH, body: `{"name":"vps1","host":"node.example.com","port":22,"user":"supermgmt","admin_user":"root","host_public_key":"` + hostKey(h.t) + `","credential_ref":"secret://ssh/default?version=1"}`}
		}},
		"POST " + wire.PathTunnelEnrollments: {prepare: func(h *harness) auditRequest {
			h.ensureInstance()
			return auditRequest{path: wire.PathTunnelEnrollments, body: `{"name":"vps1"}`}
		}},
		"POST " + wire.PathTunnelEnrollmentConfirm: onEnrollment(wire.PathTunnelEnrollmentConfirm, `{"enrollment_id":"ID","host_public_key":"KEY"}`),
		"POST " + wire.PathTunnelEnrollmentRefuse:  onEnrollment(wire.PathTunnelEnrollmentRefuse, `{"enrollment_id":"ID","host_public_key":"KEY"}`),
		"POST " + wire.PathTunnelEnrollmentCancel:  onEnrollment(wire.PathTunnelEnrollmentCancel, `{}`),
		"POST " + wire.PathProviders: {prepare: func(*harness) auditRequest {
			return auditRequest{path: wire.PathProviders, body: `{"type":"local"}`}
		}},
		"POST " + wire.PathPlans: {prepare: func(h *harness) auditRequest {
			node, _ := h.seedService()
			return auditRequest{path: wire.PathPlans, body: rebootPlan(node)}
		}},
		"POST " + wire.PathPlanSubmit: {prepare: func(h *harness) auditRequest {
			node, _ := h.seedService()
			plan := dataOf[wire.CreatedPlan](h.t, h.post(wire.PathPlans, rebootPlan(node), "seed"))
			return auditRequest{path: wire.Path(wire.PathPlanSubmit, plan.PlanID.String()), body: `{"plan_hash":"` + plan.PlanHash + `"}`}
		}},
		"POST " + wire.PathJobApprove: onJob(wire.PathJobApprove, `{"plan_hash":"HASH"}`),
		"POST " + wire.PathJobReject:  onJob(wire.PathJobReject, `{"plan_hash":"HASH","reason":"no"}`),
		"POST " + wire.PathJobCancel:  onJob(wire.PathJobCancel, `{"plan_hash":"HASH"}`),
		"POST " + wire.PathJobResolve: onJob(wire.PathJobResolve, `{"plan_hash":"HASH","outcome":"failed","note":"x"}`),
	}
	ops := operationsOf(loadSpec(t))
	for _, key := range sortedKeys(ops) {
		if strings.HasPrefix(key, "GET ") {
			continue
		}
		t.Run(key, func(t *testing.T) {
			reason, exempt := auditExempt[key]
			probe, probed := probes[key]
			why, undriven := auditUndriven[key]
			switch {
			case exempt && probed:
				t.Fatalf("%s is both probed and exempt (%s)", key, reason)
			case !exempt && !probed && !undriven:
				t.Fatalf("%s is neither probed nor in auditExempt: add a probe, or an exemption with its reason", key)
			case exempt || undriven:
				if undriven {
					t.Skipf("not driven here: %s", why)
				}
				return
			}
			method, _, _ := strings.Cut(key, " ")
			var (
				send   func(auditRequest, map[string]string) reply
				events func() int
				req    auditRequest
			)
			if probe.remote != nil {
				rem := newRemote(t)
				_, admin := rem.admin()
				req = probe.remote(rem, admin)
				send = func(r auditRequest, headers map[string]string) reply {
					var pairs []string
					for k, v := range headers {
						pairs = append(pairs, k, v)
					}
					return rem.request(method, r.path, admin.Value, r.body, pairs...)
				}
				events = func() int { return countEvents(t, rem.db) }
			} else {
				h := probe.harness(t)
				req = probe.prepare(h)
				send = func(r auditRequest, headers map[string]string) reply { return h.do(method, r.path, r.body, headers) }
				events = h.eventCount
			}
			headers := map[string]string{}
			if !req.unkeyed {
				headers[wire.HeaderIdempotencyKey] = "audit-probe"
			}
			maps.Copy(headers, req.headers)
			before := events()
			r := send(req, headers)
			if events() == before {
				t.Errorf("%s answered %d and wrote no audit event: %s", key, r.Status, r.Body)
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
