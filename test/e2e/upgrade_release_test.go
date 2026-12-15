//go:build e2e

package e2e_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/autarquico/supermgmt/test/e2e/harness"
)

// Spec docs/manual-checks/m6-release.md sections 6 and 12 (release checklist rows H6 and H12), the
// parts a job can do: an upgrade from a signed, published release, and the downgrade audit across a
// binary that predates the record.

const (
	// preM6Version is the M3 build (the first with `backup create --offline`, which the installer
	// runs from the binary it installs) labelled below the M2 build the host starts on, so that
	// installing it is a downgrade. Its code is older than the audit record.
	preM6Version = "v0.1.9"
	preM6Binary  = "/opt/sm-pre-m6"
)

// TestM6_UpgradeChainFromPublishedRelease
//
// Given a server running the sm of a published release (SM_E2E_PUBLISHED_TAG), downloaded from
// GitHub and verified against the signing key embedded in install.sh and the release checksums;
// that binary writes an offline backup. When it is upgraded to the tree under test with
// `sm install upgrade`. Then: the doctor reports the latest schema, the data made before survives,
// and the archive written by the tagged binary restores with the new build.
//
// Skips without the variable: the binary comes from the network.
func TestM6_UpgradeChainFromPublishedRelease(t *testing.T) {
	published, tag := harness.PublishedSM(t)
	h := newServerFrom(t, published, tag)
	h.stageNext()
	c := h.srv.C

	c.MustExec(h.ctx(), "systemctl", "stop", "supermgmt")
	made := c.Exec(h.ctx(), "", "runuser", "-u", "supermgmt", "--", prevBinary, "backup", "create", "--offline", "--json", "--config", harness.ServerConfig)
	if made.Code != 0 {
		t.Fatalf("%s backup create --offline exited %d\n%s", tag, made.Code, made.Output())
	}
	var archive struct {
		Path          string `json:"path"`
		SchemaVersion int    `json:"schema_version"`
	}
	if err := json.Unmarshal([]byte(made.Stdout), &archive); err != nil || archive.Path == "" {
		t.Fatalf("%s backup create --json gave no archive: %v\n%s", tag, err, made.Output())
	}
	c.MustExec(h.ctx(), "systemctl", "start", "supermgmt")
	h.srv.WaitReady(h.ctx())
	t.Logf("%s wrote %s at schema %d", tag, archive.Path, archive.SchemaVersion)

	res := h.upgrade(nextBinary)
	if res.Code != 0 {
		t.Fatalf("sm install upgrade from %s exited %d\n%s", tag, res.Code, res.Output())
	}
	h.srv.WaitReady(h.ctx())

	t.Run("the service runs the new version on the latest schema", func(t *testing.T) {
		if got := h.installedVersion(h.ctx()); got != nextVersion {
			t.Errorf("installed version %q, want %s", got, nextVersion)
		}
		if got := h.schema(harness.ServerBinary); got != latestSchema(t) {
			t.Errorf("schema %d after the upgrade, want %d", got, latestSchema(t))
		}
	})

	t.Run("data made before the upgrade is intact", h.assertDataIntact)

	t.Run("the archive written by the tagged binary restores with the new build", func(t *testing.T) {
		c.MustExec(h.ctx(), "systemctl", "stop", "supermgmt")
		restored := c.Exec(h.ctx(), "", "runuser", "-u", "supermgmt", "--", harness.ServerBinary, "backup", "restore", "--offline", archive.Path,
			"--config", harness.ServerConfig)
		if restored.Code != 0 {
			t.Fatalf("restoring the archive of %s exited %d\n%s", tag, restored.Code, restored.Output())
		}
		if got := h.schema(harness.ServerBinary); got != latestSchema(t) {
			t.Errorf("restored database is at schema %d, want %d", got, latestSchema(t))
		}
	})
}

// TestM6_UpgradeChainDowngradeToPreM6IsAuditedOnceByTheNextM6Start
//
// Given a server on the M2 release downgraded with --allow-downgrade to a build older than the audit
// record (the M3 code). Then: that binary runs and leaves the pending record in place; when a build
// with the importer is installed and starts, the event instance.downgrade_authorized appears
// exactly once, the file is gone, and a later restart does not import it again.
//
// A pre-M6 binary cannot run on a database an M6 build migrated (the schema is newer than it
// supports), so the downgrade is taken from the M2 data, which the M3 code migrates forward.
func TestM6_UpgradeChainDowngradeToPreM6IsAuditedOnceByTheNextM6Start(t *testing.T) {
	h := newPreviousServer(t)
	h.stageNext()
	c := h.srv.C
	m3 := milestones[2]
	pre := harness.BuildSM(t, "pre-m6-"+preM6Version, harness.MilestoneSource(t, m3.name, m3.commit), "linux", harness.DockerArch(t), preM6Version, "")
	c.CopyRoot(h.ctx(), pre, preM6Binary)
	c.MustExec(h.ctx(), "chmod", "0755", preM6Binary)
	pendingDir := harness.ServerData + "/audit-pending"

	if res := h.upgradeWith(preM6Binary, "--allow-downgrade"); res.Code != 0 {
		t.Fatalf("downgrade to %s exited %d\n%s", preM6Version, res.Code, res.Output())
	}
	h.srv.WaitReady(h.ctx())
	if got := h.installedVersion(h.ctx()); got != preM6Version {
		t.Fatalf("installed version %q, want %s", got, preM6Version)
	}
	if got := strings.Fields(c.Exec(h.ctx(), "", "ls", pendingDir).Stdout); len(got) != 1 {
		t.Fatalf("pending audit records under the pre-M6 binary = %v, want exactly one", got)
	}

	if res := h.upgrade(nextBinary); res.Code != 0 {
		t.Fatalf("upgrade from %s exited %d\n%s", preM6Version, res.Code, res.Output())
	}
	h.srv.WaitReady(h.ctx())

	assertImportedOnce := func(when string) {
		t.Helper()
		authorized := eventsNamed(h.allEvents(t), "instance.downgrade_authorized")
		if len(authorized) != 1 {
			t.Fatalf("%s: instance.downgrade_authorized events = %d, want 1", when, len(authorized))
		}
		if d := authorized[0].Data; d["from"] != prevVersion || d["to"] != preM6Version {
			t.Errorf("%s: downgrade event data = %v, want from %s to %s", when, d, prevVersion, preM6Version)
		}
		if left := strings.Fields(c.Exec(h.ctx(), "", "ls", pendingDir).Stdout); len(left) != 0 {
			t.Errorf("%s: pending audit records left: %v", when, left)
		}
	}
	assertImportedOnce("after the first M6 start")

	c.MustExec(h.ctx(), "systemctl", "restart", "supermgmt")
	h.srv.WaitReady(h.ctx())
	assertImportedOnce("after a restart")
}
