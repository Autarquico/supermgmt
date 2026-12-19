package runtimes

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/autarquico/supermgmt/internal/domain"
)

func TestSetupMetaGrantedOnlyListedUnitVerbPairs(t *testing.T) {
	meta := SetupMeta{Units: []UnitGrant{
		{Unit: "nginx.service", Verbs: []domain.ServiceVerb{domain.VerbRestart}},
		{Unit: "app.service", Verbs: []domain.ServiceVerb{domain.VerbStart, domain.VerbStop}},
	}}
	tests := []struct {
		unit string
		verb domain.ServiceVerb
		want bool
	}{
		{"nginx.service", domain.VerbRestart, true},
		{"nginx.service", domain.VerbStop, false},
		{"app.service", domain.VerbStop, true},
		{"app.service", domain.VerbRestart, false},
		{"other.service", domain.VerbRestart, false},
	}
	for _, tt := range tests {
		if got := meta.Granted(tt.unit, tt.verb); got != tt.want {
			t.Errorf("Granted(%s, %s) = %v, want %v", tt.unit, tt.verb, got, tt.want)
		}
	}
}

// TestSetupMetaWireFormat pins the capability metadata keys of ADR-0009 (f):
// they are persisted in node_capabilities.metadata_json and must not drift.
func TestSetupMetaWireFormat(t *testing.T) {
	meta := SetupMeta{
		SetupVersion: SetupVersion, SystemctlPath: "/usr/bin/systemctl",
		Units:    []UnitGrant{{Unit: "nginx.service", Verbs: []domain.ServiceVerb{domain.VerbRestart}}},
		LogsMode: LogsBroker, DockerAccess: true, DeployRoot: "/srv/supermgmt",
		KeyRef: "secret://ssh/default", KeyVersion: 1, KeyFingerprint: "SHA256:abc",
	}
	got, err := json.Marshal(meta)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"setup_version":4,"systemctl_path":"/usr/bin/systemctl","units":[{"unit":"nginx.service","verbs":["restart"]}],` +
		`"logs_mode":"broker","docker_access":true,"deploy_root":"/srv/supermgmt","key_ref":"secret://ssh/default","key_version":1,"key_fingerprint":"SHA256:abc"}`
	if string(got) != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestSetupMetaTunnelWireFormatAndCompatibility(t *testing.T) {
	at := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
	got, err := json.Marshal(SetupMeta{SetupVersion: SetupVersion, Tunnel: &TunnelMeta{Hostname: "ssh-web1.example.com", InstalledAt: at}})
	if err != nil || !strings.Contains(string(got), `"tunnel":{"hostname":"ssh-web1.example.com","installed_at":"2026-10-15T12:00:00Z"}`) {
		t.Errorf("got %s, %v", got, err)
	}
	if got, _ := json.Marshal(SetupMeta{SetupVersion: SetupVersion}); strings.Contains(string(got), "tunnel") {
		t.Errorf("an unset tunnel must be omitted: %s", got)
	}
	var old SetupMeta
	v2 := `{"setup_version":2,"systemctl_path":"/usr/bin/systemctl","units":[],"logs_mode":"broker","docker_access":false,"key_ref":"secret://ssh/default","key_version":1,"key_fingerprint":"SHA256:abc"}`
	if err := json.Unmarshal([]byte(v2), &old); err != nil || old.Tunnel != nil || old.SetupVersion != 2 {
		t.Errorf("v2 metadata = %+v, %v", old, err)
	}
}

func TestSetupMetaOmitsAnUnsetDeployRoot(t *testing.T) {
	got, err := json.Marshal(SetupMeta{SetupVersion: SetupVersion})
	if err != nil || strings.Contains(string(got), "deploy_root") {
		t.Errorf("got %s, %v", got, err)
	}
}

func TestSetupMetaProxmoxStateRoundTripsAndOlderVersionsReadAsNone(t *testing.T) {
	at := time.Date(2026, 10, 30, 8, 0, 0, 0, time.UTC)
	meta := SetupMeta{SetupVersion: SetupVersion, Proxmox: &ProxmoxMeta{
		CAPEM: "ca", TokenRef: "secret://proxmox/pve1", TokenID: "sm-x@pve!sm", TLSServerName: "localhost", RelayPath: "/usr/bin/socat", InstalledAt: at,
	}}
	raw, err := json.Marshal(meta)
	if err != nil {
		t.Fatal(err)
	}
	var back SetupMeta
	if err := json.Unmarshal(raw, &back); err != nil || back.ProxmoxState() == nil || *back.ProxmoxState() != *meta.Proxmox {
		t.Fatalf("round trip: %+v, %v", back, err)
	}
	if got, _ := json.Marshal(SetupMeta{SetupVersion: SetupVersion}); strings.Contains(string(got), "proxmox") {
		t.Errorf("an absent Proxmox state is written: %s", got)
	}
	for v := 1; v <= 3; v++ {
		old := `{"setup_version":` + string(rune('0'+v)) + `,"systemctl_path":"/usr/bin/systemctl","units":[],"logs_mode":"journal-group","docker_access":false,"key_ref":"secret://ssh/default","key_version":1,"key_fingerprint":"f"}`
		var m SetupMeta
		if err := json.Unmarshal([]byte(old), &m); err != nil || m.ProxmoxState() != nil || m.SetupVersion != v {
			t.Errorf("version %d: %+v, %v", v, m, err)
		}
		m.Proxmox = meta.Proxmox // a stray field on an old version is still "no Proxmox"
		if m.ProxmoxState() != nil {
			t.Errorf("version %d reads a Proxmox state", v)
		}
	}
}

func TestProxmoxMetaTLSTrust(t *testing.T) {
	raw, err := json.Marshal(ProxmoxMeta{TLSTrust: TLSTrustSystem})
	if err != nil || !strings.Contains(string(raw), `"tls_trust":"system"`) {
		t.Fatalf("json = %s, err = %v", raw, err)
	}
	var back ProxmoxMeta
	if err := json.Unmarshal(raw, &back); err != nil || back.TLSTrust != TLSTrustSystem {
		t.Fatalf("round trip = %+v, err = %v", back, err)
	}
	var legacy ProxmoxMeta
	if err := json.Unmarshal([]byte(`{"ca_pem":"x","token_ref":"r"}`), &legacy); err != nil {
		t.Fatal(err)
	}
	if got, err := legacy.EffectiveTLSTrust(); err != nil || got != TLSTrustClusterCA {
		t.Errorf("legacy trust = %q, err = %v", got, err)
	}
	if got, err := (ProxmoxMeta{TLSTrust: TLSTrustSystem}).EffectiveTLSTrust(); err != nil || got != TLSTrustSystem {
		t.Errorf("system trust = %q, err = %v", got, err)
	}
	if _, err := (ProxmoxMeta{TLSTrust: "bogus"}).EffectiveTLSTrust(); err == nil {
		t.Error("an unknown trust was accepted")
	}
	if strings.Contains(mustJSON(t, ProxmoxMeta{}), "tls_trust") {
		t.Error("an unset trust was written")
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
