package docs_test

import (
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// Release checklist H19: the status of an ADR is written twice, in the ADR's own "- Status:" line and
// in its row of docs/adr/README.md. The two must agree on the keyword (Accepted, Proposed,
// Superseded, Partly superseded) and, for a superseded ADR, on the ADRs that supersede it. Text
// after the keyword ("Accepted (amended in M6: ...)") is commentary and is not compared.

var (
	adrFileName  = regexp.MustCompile(`^(\d{4})-.*\.md$`)
	adrIndexRow  = regexp.MustCompile(`^\|\s*\[(\d{4})\]\(([^)]+)\)\s*\|[^|]*\|(.*)\|[^|]*\|\s*$`)
	adrStatusRow = regexp.MustCompile(`(?m)^- Status:\s*(.+?)\s*$`)
	adrReference = regexp.MustCompile(`ADR-(\d{4})`)
)

// adrStatus is what two statuses must share: the keyword and, for the superseded kinds, the
// superseding ADRs.
type adrStatus struct {
	keyword string
	by      string
}

func parseADRStatus(text string) adrStatus {
	lower := strings.ToLower(strings.TrimSpace(text))
	var keyword string
	for _, k := range []string{"partly superseded", "superseded", "accepted", "proposed"} {
		if strings.HasPrefix(lower, k) {
			keyword = k
			break
		}
	}
	if keyword == "" {
		return adrStatus{keyword: "unrecognised: " + text}
	}
	if !strings.Contains(keyword, "superseded") {
		return adrStatus{keyword: keyword}
	}
	var refs []string
	for _, m := range adrReference.FindAllStringSubmatch(text, -1) {
		refs = append(refs, m[1])
	}
	sort.Strings(refs)
	return adrStatus{keyword: keyword, by: strings.Join(refs, ",")}
}

func TestEveryADRStatusAgreesWithItsRowInTheIndex(t *testing.T) {
	root := repoRoot(t)
	rows := map[string]struct{ file, status string }{}
	for _, line := range strings.Split(readRepoFile(t, "docs/adr/README.md"), "\n") {
		if m := adrIndexRow.FindStringSubmatch(line); m != nil {
			rows[m[1]] = struct{ file, status string }{m[2], m[3]}
		}
	}
	if len(rows) == 0 {
		t.Fatal("docs/adr/README.md has no ADR rows")
	}

	files, err := filepath.Glob(filepath.Join(root, "docs/adr/[0-9][0-9][0-9][0-9]-*.md"))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, path := range files {
		name := filepath.Base(path)
		number := adrFileName.FindStringSubmatch(name)[1]
		seen[number] = true
		row, indexed := rows[number]
		if !indexed {
			t.Errorf("docs/adr/%s has no row in docs/adr/README.md", name)
			continue
		}
		if row.file != name {
			t.Errorf("ADR-%s: the index links %s, the file is %s", number, row.file, name)
		}
		line := adrStatusRow.FindStringSubmatch(readRepoFile(t, "docs/adr/"+name))
		if line == nil {
			t.Errorf("docs/adr/%s has no \"- Status:\" line", name)
			continue
		}
		if got, want := parseADRStatus(line[1]), parseADRStatus(row.status); got != want {
			t.Errorf("ADR-%s: the file says %q, the index says %q", number, line[1], strings.TrimSpace(row.status))
		}
	}
	for number := range rows {
		if !seen[number] {
			t.Errorf("docs/adr/README.md lists ADR-%s, which has no file", number)
		}
	}
}

func TestADRStatusComparisonIgnoresTextAfterTheKeyword(t *testing.T) {
	cases := []struct {
		file, index string
		agree       bool
	}{
		{"Accepted", "Accepted (amended in M6: clock skew)", true},
		{"Accepted (implementation in M2)", "Accepted", true},
		{"Proposed; amended by ADR-0043 (a route publishes a node port)", "Proposed; amended by [ADR-0043](0043-x.md)", true},
		{"Superseded by ADR-0043", "Superseded by [ADR-0043](0043-x.md)", true},
		{"Superseded by ADR-0043", "Superseded by [ADR-0044](0044-x.md)", false},
		{"Partly superseded by ADR-0043 (the API)", "Partly superseded by [ADR-0043](0043-x.md)", true},
		{"Partly superseded by ADR-0043", "Superseded by [ADR-0043](0043-x.md)", false},
		{"Accepted", "Proposed", false},
		{"Accepted", "Superseded by [ADR-0043](0043-x.md)", false},
	}
	for _, c := range cases {
		if got := parseADRStatus(c.file) == parseADRStatus(c.index); got != c.agree {
			t.Errorf("file %q vs index %q: agree = %v, want %v", c.file, c.index, got, c.agree)
		}
	}
}
