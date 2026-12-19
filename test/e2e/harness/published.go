//go:build e2e

package harness

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// PublishedTagEnv names the published release the e2e-chain job upgrades from (for example
// v0.1.0-rc.5). Unset, the tests that need it skip: they download from GitHub.
const PublishedTagEnv = "SM_E2E_PUBLISHED_TAG"

// PublishedSM is the linux `sm` of a release published on GitHub, for the docker architecture.
// It is downloaded with `gh release download` (GH_TOKEN in CI), then checked the way a user
// would: checksums.txt against the trust root embedded in install.sh of this tree
// (packaging/release/verify-asset.sh), and the archive against its line in checksums.txt. The
// binary is therefore the one the release key signed, not one built from this tree.
// It skips when PublishedTagEnv is unset.
func PublishedSM(t testing.TB) (path, version string) {
	t.Helper()
	tag := os.Getenv(PublishedTagEnv)
	if tag == "" {
		t.Skipf("%s is not set: no published release to upgrade from (it needs the network)", PublishedTagEnv)
	}
	arch := DockerArch(t)
	path, err := once("published-"+tag+"-"+arch, func() (string, error) { return fetchPublishedSM(tag, arch) })
	if err != nil {
		t.Fatal(err)
	}
	return path, tag
}

func fetchPublishedSM(tag, arch string) (string, error) {
	dir := filepath.Join(workDir, "published-"+tag+"-"+arch)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	archive := fmt.Sprintf("sm_%s_linux_%s.tar.gz", strings.TrimPrefix(tag, "v"), arch)
	ctx := context.Background()
	res, err := Run(ctx, dir, nil, "", "gh", "release", "download", tag, "--repo", publishedRepo,
		"--pattern", archive, "--pattern", "checksums.txt", "--pattern", "checksums.txt.sig")
	if e := commandError("gh release download "+tag, res, err); e != nil {
		return "", e
	}
	res, err = Run(ctx, RepoRoot(), nil, "", filepath.Join(RepoRoot(), "packaging/release/verify-asset.sh"),
		filepath.Join(dir, "checksums.txt"), filepath.Join(RepoRoot(), "install.sh"))
	if e := commandError("signature of the checksums of "+tag, res, err); e != nil {
		return "", e
	}
	if err := checkListedDigest(filepath.Join(dir, "checksums.txt"), filepath.Join(dir, archive)); err != nil {
		return "", err
	}
	return extractSM(filepath.Join(dir, archive), filepath.Join(dir, "sm"))
}

// publishedRepo is where the releases live.
const publishedRepo = "autarquico/supermgmt"

// checkListedDigest fails unless checksums lists the SHA-256 of the file at path under its name.
func checkListedDigest(checksums, path string) error {
	raw, err := os.ReadFile(checksums)
	if err != nil {
		return err
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(body)
	want := hex.EncodeToString(sum[:]) + "  " + filepath.Base(path)
	for _, line := range strings.Split(string(raw), "\n") {
		if line == want {
			return nil
		}
	}
	return fmt.Errorf("%s does not list %q", checksums, want)
}

// extractSM writes the `sm` member of a release archive to out (mode 0755).
func extractSM(archive, out string) (string, error) {
	f, err := os.Open(archive)
	if err != nil {
		return "", err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return "", err
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return "", fmt.Errorf("%s has no sm member", archive)
		}
		if err != nil {
			return "", err
		}
		if h.Name != "sm" {
			continue
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			return "", err
		}
		return out, os.WriteFile(out, body, 0o755)
	}
}
