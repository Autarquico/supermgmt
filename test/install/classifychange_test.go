package install_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const classifyChangeScript = "../../packaging/ci/classify-change.sh"

// classify builds a base commit (README.md, internal/app/jobs.go) and a merge commit on top
// of it that writes files ("a -> b" renames a), then runs the script there for event, and
// returns what it wrote to GITHUB_OUTPUT.
func classify(t *testing.T, event string, files ...string) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not on PATH")
	}
	script, err := filepath.Abs(classifyChangeScript)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid", "GIT_CONFIG_GLOBAL=/dev/null")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	write := func(name string) {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(name+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	git("init", "-q", "-b", "main")
	write("README.md")
	write("internal/app/jobs.go")
	git("add", ".")
	git("commit", "-q", "-m", "base")
	git("checkout", "-q", "-b", "pr")
	for _, f := range files {
		if from, to, ok := strings.Cut(f, " -> "); ok { // a rename
			if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, to)), 0o755); err != nil {
				t.Fatal(err)
			}
			git("mv", from, to)
			continue
		}
		write(f)
	}
	git("add", ".")
	git("commit", "-q", "--allow-empty", "-m", "change")
	git("checkout", "-q", "main")
	git("merge", "-q", "--no-ff", "-m", "merge", "pr") // the merge commit GitHub checks out for a PR

	output := filepath.Join(dir, "github-output")
	cmd := exec.CommandContext(t.Context(), "bash", script)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "EVENT="+event, "GITHUB_OUTPUT="+output)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("classify-change.sh: %v: %s", err, out)
	}
	got, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(got))
}

func TestClassifyChange_APullRequestOfOnlyDocsSkipsTheCode(t *testing.T) {
	if got := classify(t, "pull_request", "README.md", "docs/guide.md", "docs/img/flow.svg", "site/src/index.astro", ".github/ISSUE_TEMPLATE/bug.md"); got != "code=false" {
		t.Fatalf("docs-only pull request: got %q, want code=false", got)
	}
}

func TestClassifyChange_AnyOtherFileRunsTheCode(t *testing.T) {
	for _, f := range []string{
		"internal/app/added.go", "Makefile", ".github/workflows/ci.yml", "go.mod", "docs.go", "markdown.mdx",
		"test/fixtures/migrations/PROVENANCE.md", // a .md that tests read as data
		"internal/app/jobs.go -> docs/jobs.go",   // a rename into docs/ removes code
		"internal/app/jobs.go -> jobs.md",
	} {
		if got := classify(t, "pull_request", "docs/guide.md", f); got != "code=true" {
			t.Errorf("pull request with %s: got %q, want code=true", f, got)
		}
	}
}

func TestClassifyChange_APushAlwaysRunsTheCode(t *testing.T) {
	if got := classify(t, "push", "docs/guide.md"); got != "code=true" {
		t.Fatalf("push of docs: got %q, want code=true", got)
	}
}

func TestClassifyChange_AnEmptyPullRequestRunsTheCode(t *testing.T) {
	if got := classify(t, "pull_request"); got != "code=true" {
		t.Fatalf("empty pull request: got %q, want code=true", got)
	}
}

// Only the jobs that build or test code may skip on a docs-only pull request, and only so
// that every required check name still reports: a non-matrix job skips as a whole and must
// still run when the classification failed (code is then empty, never 'false'); a matrix
// job keeps running so its legs report their own names, and gates each step instead.
func TestCI_DocsOnlySkippingKeepsEveryRequiredCheckReporting(t *testing.T) {
	const code = "needs.changes.outputs.code != 'false'"
	var wf struct {
		Jobs map[string]struct {
			Needs    any            `yaml:"needs"`
			If       string         `yaml:"if"`
			RunsOn   string         `yaml:"runs-on"`
			Strategy map[string]any `yaml:"strategy"`
			Steps    []struct {
				If string `yaml:"if"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(repoWorkflows(t)["ci.yml"]), &wf); err != nil {
		t.Fatal(err)
	}
	if _, ok := wf.Jobs["changes"]; !ok {
		t.Fatal("ci.yml has no changes job")
	}
	for _, name := range []string{"docs-check", "site", "secret-scan", "generate"} {
		if wf.Jobs[name].Needs != nil {
			t.Errorf("%s checks documentation and must run on every change", name)
		}
	}
	for _, name := range sortedKeys(wf.Jobs) {
		j := wf.Jobs[name]
		if j.Needs != "changes" {
			continue
		}
		if j.Strategy == nil {
			if j.If != "${{ !cancelled() && "+code+" }}" {
				t.Errorf("%s: job-level if is %q, want it to run unless the change is docs-only", name, j.If)
			}
			continue
		}
		if j.If != "${{ !cancelled() }}" {
			t.Errorf("%s is a matrix job: a job-level skip reports one check without its matrix names (if %q)", name, j.If)
		}
		if strings.Contains(j.RunsOn, "matrix.") && !strings.Contains(j.RunsOn, code) {
			t.Errorf("%s: runs-on %q does not fall back to Linux for a docs-only change", name, j.RunsOn)
		}
		for i, s := range j.Steps {
			if !strings.Contains(s.If, code) {
				t.Errorf("%s step %d runs on a docs-only change (if %q)", name, i+1, s.If)
			}
		}
	}
}

// A file list past the pipe buffer must not turn a code change into a docs-only one.
func TestClassifyChange_AHugePullRequestWithCodeRunsTheCode(t *testing.T) {
	files := []string{"api/added.go"} // sorts first, so grep finds it before reading the rest
	for i := range 2500 {
		files = append(files, fmt.Sprintf("docs/generated/a-fairly-long-page-name-to-fill-the-buffer-%04d.md", i))
	}
	if got := classify(t, "pull_request", files...); got != "code=true" {
		t.Fatalf("2501 files with one Go file: got %q, want code=true", got)
	}
}
