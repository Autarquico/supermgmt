package database

import (
	"context"
	"strings"
	"testing"
)

func TestMigration000017KeepsEverySessionRowAndAdmitsBmon(t *testing.T) {
	ctx := context.Background()
	db := migratedTo(t, 16)
	execAll(t, db,
		`INSERT INTO identities (id, actor_type, subject, created_at) VALUES ('id-1', 'human', 'alice', 1)`,
		`INSERT INTO providers (id, type, name, origin, created_at, updated_at) VALUES ('p-1', 'ssh', 'lab', 'api', 1, 1)`,
		`INSERT INTO nodes (id, provider_id, native_id, name, kind, management_state, reachability, created_at, updated_at)
			VALUES ('n-1', 'p-1', 'n-1', 'web', 'ssh', 'managed', 'unknown', 1, 1)`,
		`INSERT INTO interactive_sessions (id, identity_id, node_id, tool, state, exit_code, end_reason, created_at, ended_at) VALUES
			('s-issued', 'id-1', 'n-1', 'shell', 'issued', NULL, NULL, 1000, NULL),
			('s-ended', 'id-1', 'n-1', 'btop', 'ended', 130, 'exited', 2000, 3000),
			('s-failed', 'id-1', 'n-1', 'lazydocker', 'ended', 127, 'launch_failed', 4000, 5000),
			('s-abandoned', 'id-1', 'n-1', 'tmux', 'abandoned', NULL, 'abandoned', 6000, 7000)`)
	rows := func() string {
		var out []string
		r, err := db.Reader().QueryContext(ctx, `SELECT id || '|' || identity_id || '|' || node_id || '|' || tool || '|' || state || '|' ||
			COALESCE(exit_code, 'null') || '|' || COALESCE(end_reason, 'null') || '|' || created_at || '|' || COALESCE(ended_at, 'null')
			FROM interactive_sessions ORDER BY id`)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		for r.Next() {
			var row string
			if err := r.Scan(&row); err != nil {
				t.Fatal(err)
			}
			out = append(out, row)
		}
		if err := r.Err(); err != nil {
			t.Fatal(err)
		}
		return strings.Join(out, "\n")
	}
	before := rows()

	if err := MigrateUpTo(ctx, db, 17); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	if after := rows(); after != before || strings.Count(after, "\n") != 3 {
		t.Errorf("rows changed:\nbefore %s\nafter  %s", before, after)
	}
	insert := func(id, node, tool, state, reason string) error {
		return db.WithWriteTx(ctx, func(ctx context.Context, tx *Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO interactive_sessions (id, identity_id, node_id, tool, state, end_reason, created_at)
				VALUES (?, 'id-1', ?, ?, ?, NULLIF(?, ''), 8000)`, id, node, tool, state, reason)
			return err
		})
	}
	for name, err := range map[string]error{
		"bmon accepted":       insert("a", "n-1", "bmon", "issued", ""),
		"control valid shell": insert("b", "n-1", "shell", "issued", ""),
	} {
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	refused := map[string]error{
		"unknown tool":   insert("c", "n-1", "vim", "issued", ""),
		"unknown state":  insert("d", "n-1", "bmon", "paused", ""),
		"unknown reason": insert("e", "n-1", "bmon", "ended", "crashed"),
		"duplicate id":   insert("a", "n-1", "bmon", "issued", ""),
		"unknown node":   insert("f", "ghost", "bmon", "issued", ""),
	}
	for name, err := range refused {
		if err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	var strict int
	if err := db.Reader().QueryRowContext(ctx, `SELECT strict FROM pragma_table_list('interactive_sessions')`).Scan(&strict); err != nil || strict != 1 {
		t.Errorf("interactive_sessions strict = %d, %v", strict, err)
	}
}
