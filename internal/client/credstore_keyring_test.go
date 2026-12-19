//go:build keyring

package client_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/autarquico/supermgmt/internal/client"
)

// TestSecretServiceRoundTrip needs a real secret-tool and an unlocked Secret Service on the session
// bus; test/install/keyring.sh builds that in a container (make keyring-test).
func TestSecretServiceRoundTrip(t *testing.T) {
	ctx := context.Background()
	configDir := t.TempDir()
	store := client.OpenCredentialStore("linux", os.Environ(), configDir)
	const profile = "prod"

	lookup := func() (string, error) {
		out, err := exec.CommandContext(ctx, "secret-tool", "lookup", "service", "supermgmt", "account", profile).Output()
		return strings.TrimSpace(string(out)), err
	}

	location, err := store.Set(ctx, profile, testToken)
	if err != nil {
		t.Fatalf("Set: %v", err)
	}
	if want := "the desktop secret service (secret-tool)"; location != want {
		t.Errorf("location = %q, want %q", location, want)
	}
	if _, err := os.Stat(filepath.Join(configDir, "credentials.json")); err == nil {
		t.Error("the token also landed in the credentials file")
	}
	if got, err := lookup(); err != nil || got != testToken {
		t.Errorf("secret-tool lookup = %q, %v, want the stored token", got, err)
	}
	if got, err := store.Get(ctx, profile); err != nil || got != testToken {
		t.Errorf("Get = %q, %v", got, err)
	}

	const replacement = "sm1_ZyXwVuTsRqPoNmLkJiHgFeDcBa9876543210-_ZyXwVu"
	if _, err := store.Set(ctx, profile, replacement); err != nil {
		t.Fatalf("Set again: %v", err)
	}
	if got, err := store.Get(ctx, profile); err != nil || got != replacement {
		t.Errorf("Get after replacing = %q, %v", got, err)
	}

	if err := store.Delete(ctx, profile); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := store.Get(ctx, profile); !errors.Is(err, client.ErrNoCredential) {
		t.Errorf("Get after Delete: %v, want ErrNoCredential", err)
	}
	if got, err := lookup(); err == nil && got != "" {
		t.Errorf("secret-tool still finds %q after Delete", got)
	}
}
