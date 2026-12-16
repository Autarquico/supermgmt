package app

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/autarquico/supermgmt/internal/database"
	"github.com/autarquico/supermgmt/internal/domain"
	"github.com/autarquico/supermgmt/internal/domain/domaintest"
)

// templateCache holds one migrated database per starting clock instant: the
// migration ledger records applied_at, so a template is only reusable by a
// fixture whose clock starts at the same instant.
var templateCache = struct {
	mu   sync.Mutex
	dir  string
	byAt map[int64]string
	// builds counts the migrations run per instant; a template reused is never built twice.
	builds map[int64]int
}{byAt: map[int64]string{}, builds: map[int64]int{}}

func TestMain(m *testing.M) {
	code := m.Run()
	if templateCache.dir != "" {
		_ = os.RemoveAll(templateCache.dir)
	}
	os.Exit(code)
}

// migratedDB opens a private copy of a migrated database whose ledger was
// stamped at clock's current instant. The schema is migrated once per
// instant and test binary; every call gets its own file.
func migratedDB(t *testing.T, clock *domaintest.FakeClock) *database.DB {
	t.Helper()
	ctx := context.Background()
	template := migratedTemplate(t, clock.Now())
	copyPath := filepath.Join(t.TempDir(), "sm.db")
	content, err := os.ReadFile(template)
	if err != nil {
		t.Fatalf("read template: %v", err)
	}
	if err := os.WriteFile(copyPath, content, 0o600); err != nil {
		t.Fatalf("copy template: %v", err)
	}
	db, err := database.Open(ctx, copyPath, database.Options{Clock: clock})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func migratedTemplate(t *testing.T, at time.Time) string {
	t.Helper()
	templateCache.mu.Lock()
	defer templateCache.mu.Unlock()
	key := at.UnixNano()
	if path, ok := templateCache.byAt[key]; ok {
		return path
	}
	if templateCache.dir == "" {
		dir, err := os.MkdirTemp("", "app-template-")
		if err != nil {
			t.Fatalf("template dir: %v", err)
		}
		templateCache.dir = dir
	}
	ctx := context.Background()
	src, err := database.Open(ctx, filepath.Join(templateCache.dir, "src-"+strconv.FormatInt(key, 10)+".db"),
		database.Options{Clock: domaintest.NewFakeClock(at)})
	if err != nil {
		t.Fatalf("Open template: %v", err)
	}
	defer src.Close()
	if err := src.Migrate(ctx); err != nil {
		t.Fatalf("Migrate template: %v", err)
	}
	path := filepath.Join(templateCache.dir, strconv.FormatInt(key, 10)+".db")
	if _, err := src.SnapshotTo(ctx, path); err != nil {
		t.Fatalf("SnapshotTo template: %v", err)
	}
	templateCache.byAt[key] = path
	templateCache.builds[key]++
	return path
}

func TestFixtureStartsFromMigratedCopy(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	latest, err := database.LatestSchemaVersion()
	if err != nil {
		t.Fatal(err)
	}
	first, second := newFixture(t), newFixture(t)

	snap, err := first.db.SnapshotTo(ctx, filepath.Join(t.TempDir(), "check.db"))
	if err != nil {
		t.Fatal(err)
	}
	if snap.SchemaVersion != latest {
		t.Fatalf("schema version = %d, want latest %d", snap.SchemaVersion, latest)
	}

	count := func(f *fixture) int {
		var n int
		if err := f.db.Reader().QueryRowContext(ctx, `SELECT COUNT(*) FROM environments`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := count(second)
	err = first.db.WithWriteTx(ctx, func(ctx context.Context, tx *database.Tx) error {
		_, err := database.CreateEnvironment(ctx, tx, domain.Environment{
			ID: first.ids.NewID(), Name: "only-in-first", RiskLevel: domain.EnvironmentProduction, ApprovalsRequired: 1,
		})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := count(second); got != before {
		t.Fatalf("second fixture sees %d environments, want %d: writes leaked between fixtures", got, before)
	}
}

func TestMigrationsRunOncePerClockInstantHoweverManyDatabasesAreOpened(t *testing.T) {
	t.Parallel()
	at := epoch.Add(1234567 * time.Hour) // an instant no other test starts from
	other := at.Add(time.Second)
	for range 3 {
		migratedDB(t, domaintest.NewFakeClock(at))
	}
	migratedDB(t, domaintest.NewFakeClock(other))
	migratedDB(t, domaintest.NewFakeClock(other))

	templateCache.mu.Lock()
	defer templateCache.mu.Unlock()
	for _, instant := range []time.Time{at, other} {
		if got := templateCache.builds[instant.UnixNano()]; got != 1 {
			t.Errorf("migrations ran %d times for %v, want once", got, instant)
		}
	}
}
