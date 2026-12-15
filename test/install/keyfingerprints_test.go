package install_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const keyFingerprintsScript = "../../packaging/release/key-fingerprints.sh"

// securityFingerprint is the fingerprint SECURITY.md publishes for the release key.
func securityFingerprint(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("../../SECURITY.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if rest, ok := strings.CutPrefix(line, "Fingerprint: "); ok {
			return strings.TrimSpace(rest)
		}
	}
	t.Fatal("SECURITY.md publishes no fingerprint")
	return ""
}

func runKeyFingerprints(t *testing.T, trust string) (int, string) {
	t.Helper()
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not on PATH")
	}
	out, err := exec.CommandContext(t.Context(), "sh", keyFingerprintsScript, trust).Output()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0, string(out)
	case errors.As(err, &exit):
		return exit.ExitCode(), string(out)
	}
	t.Fatalf("key-fingerprints.sh did not run: %v", err)
	return -1, ""
}

// The release notes publish what the scripts trust, and SECURITY.md is the out-of-band copy of it.
func TestKeyFingerprints_TrustBlocksCarryTheKeyThatSecurityMdPublishes(t *testing.T) {
	want := securityFingerprint(t)
	for _, script := range []string{"../../install.sh", "../../scripts/join.sh"} {
		code, out := runKeyFingerprints(t, script)
		if code != 0 || strings.TrimSpace(out) != want {
			t.Errorf("%s: exit %d, fingerprints %q, want %q", script, code, out, want)
		}
	}
}

func TestKeyFingerprints_OneLinePerKeyOfABareAllowedSignersFile(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"a", "b"} {
		if err := script(t, "../../packaging/release/testkey.sh", filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	a, _ := os.ReadFile(filepath.Join(dir, "a", "allowed_signers"))
	b, _ := os.ReadFile(filepath.Join(dir, "b", "allowed_signers"))
	both := filepath.Join(dir, "allowed_signers")
	if err := os.WriteFile(both, append(a, b...), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out := runKeyFingerprints(t, both)
	lines := strings.Fields(out)
	if code != 0 || len(lines) != 2 || lines[0] == lines[1] || !strings.HasPrefix(lines[0], "SHA256:") {
		t.Errorf("exit %d, output %q, want two distinct SHA256 fingerprints", code, out)
	}
}

func TestKeyFingerprints_NoKeyIsAnError(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "install.sh")
	if err := os.WriteFile(empty, []byte("# BEGIN allowed_signers\n# END allowed_signers\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out := runKeyFingerprints(t, empty); code != 1 {
		t.Errorf("exit %d (%q), want 1", code, out)
	}
	if code, _ := runKeyFingerprints(t, filepath.Join(t.TempDir(), "missing")); code != 2 {
		t.Errorf("a missing file exits %d, want 2", code)
	}
}

func script(t *testing.T, path string, args ...string) error {
	t.Helper()
	return exec.CommandContext(t.Context(), "sh", append([]string{path}, args...)...).Run()
}
