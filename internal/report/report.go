package report

import (
	"bytes"
	"fmt"
	"sort"
	"strconv"
	"strings"

	bomcontext "pqtrail/internal/context"
	"pqtrail/internal/mdtext"
)

// Location is a source position of a cryptographic asset.
type Location struct {
	File string
	Line int
	// API called at this position, "" if unknown; Test marks test code.
	API  string
	Test bool
}

// Finding is one policy finding, already resolved to its asset.
type Finding struct {
	RuleID    string
	Severity  string
	Deadline  string
	Message   string
	AssetRef  string
	AssetName string
	Source    string // human readable citation, e.g. "BSI TR-02102-1 2026-01, §2.1, p. 18"
	Locations []Location
	// Criticality of the asset in the evaluation context; "" if unknown.
	Criticality string
	// Acceptance is set when this finding is covered by a risk acceptance.
	// Nil, or a Status of "", means the findings table is unchanged.
	Acceptance *Acceptance
}

// Acceptance is a risk acceptance that covers one finding.
type Acceptance struct {
	// Status is the literal token "kabul edildi" when the finding is accepted.
	// The Markdown output must contain those exact bytes (the words are ASCII
	// and must not gain backslashes).
	Status string
	// Approver IDs, already distinct, in the order to display.
	Approvers []string
	// Expires is the inclusive UTC civil date YYYY-MM-DD, or empty.
	Expires string
}

// Policy identifies one evaluated policy bundle.
type Policy struct{ Name, Version, Digest string }

// Asset is one cryptographic asset of the CBOM.
type Asset struct {
	Ref       string
	Name      string
	Primitive string
	Resolved  bool
	API       string
	Locations []Location
}

// Data is everything the report shows. Render is a pure function of Data.
type Data struct {
	Target         string
	Commit         string
	ScannerVersion string
	CBOMDigest     string
	Profile        *Policy // nil if the policies were named one by one
	Policies       []Policy
	Engine         string
	EngineVersion  string
	EvaluationDate string
	// DateOverridden marks an evaluation date chosen by the operator that was
	// not the day of the scan.
	DateOverridden bool
	ContextDigest  string
	// Context is the applied evaluation context, nil if unknown. ContextGiven
	// says that it comes from an operator's file, not from the defaults.
	Context      *bomcontext.Analysis
	ContextGiven bool
	ResultDigest string
	Assets       []Asset
	Findings     []Finding
	Limits       []string
	// Coverage lists scan coverage facts (files scanned, skipped counts and
	// skipped paths) from the CBOM metadata, so nothing is skipped silently.
	Coverage []string
	// Roadmap is a rendered Markdown section (internal/roadmap), inserted
	// verbatim; its producer escapes untrusted text.
	Roadmap []byte
}

var severityRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

func rank(s string) int {
	if r, ok := severityRank[s]; ok {
		return r
	}
	return len(severityRank)
}

// deadlineKey sorts empty deadlines (meaning "now") first.
func deadlineKey(d string) string {
	if d == "" {
		return "0000-00-00"
	}
	return d
}

// SortFindings orders findings by severity, then deadline, rule and asset.
func SortFindings(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if rank(a.Severity) != rank(b.Severity) {
			return rank(a.Severity) < rank(b.Severity)
		}
		if deadlineKey(a.Deadline) != deadlineKey(b.Deadline) {
			return deadlineKey(a.Deadline) < deadlineKey(b.Deadline)
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		return a.AssetRef < b.AssetRef
	})
}

var cell = mdtext.Cell

// testMark follows locations the scanner marked as test code.
const testMark = " (test code)"

func locs(ls []Location, max int) string {
	if len(ls) == 0 {
		return "—"
	}
	parts := make([]string, 0, len(ls))
	for i, l := range ls {
		if i == max {
			parts = append(parts, fmt.Sprintf("+%d more", len(ls)-max))
			break
		}
		// Escaped one by one so a long path cannot cut off the rest.
		parts = append(parts, place(l))
	}
	return strings.Join(parts, ", ")
}

func place(l Location) string {
	p := cell(l.File)
	if l.Line > 0 {
		p += ":" + strconv.Itoa(l.Line)
	}
	if l.Test {
		p += testMark
	}
	return p
}

// acceptanceShown is true when the findings table gains an Acceptance column.
func acceptanceShown(fs []Finding) bool {
	for _, f := range fs {
		if f.Acceptance != nil && f.Acceptance.Status != "" {
			return true
		}
	}
	return false
}

// acceptanceCell renders one finding's acceptance. The status token is written
// raw. Each approver id and the expiry are escaped on their own, so a special
// character inside an id cannot escape or cut off the rest of the cell.
func acceptanceCell(a *Acceptance) string {
	if a == nil || a.Status == "" {
		return "—"
	}
	if len(a.Approvers) == 0 && a.Expires == "" {
		return a.Status
	}
	var b strings.Builder
	b.WriteString(a.Status)
	b.WriteString(" (")
	for i, id := range a.Approvers {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(cell(id))
	}
	if a.Expires != "" {
		if len(a.Approvers) > 0 {
			b.WriteString("; ")
		}
		b.WriteString("until ")
		b.WriteString(cell(a.Expires))
	}
	b.WriteByte(')')
	return b.String()
}

// Render produces the Markdown report. Output is deterministic for equal input.
func Render(d Data) []byte {
	var b bytes.Buffer
	fs := append([]Finding(nil), d.Findings...)
	SortFindings(fs)

	counts := map[string]int{}
	for _, f := range fs {
		counts[f.Severity]++
	}
	resolved, unresolved := 0, 0
	for _, a := range d.Assets {
		if a.Resolved {
			resolved++
		} else {
			unresolved++
		}
	}

	fmt.Fprintf(&b, "# pqtrail report: %s\n\n", cell(d.Target))
	b.WriteString("## Summary\n\n")
	b.WriteString("| | |\n|---|---|\n")
	rows := [][2]string{ // values are escaped here: only they may be untrusted
		{"Target", cell(d.Target)}, {"Commit", cell(d.Commit)}, {"Scanner", cell(d.ScannerVersion)},
		{"CBOM digest", cell(d.CBOMDigest)},
	}
	if p := d.Profile; p != nil {
		rows = append(rows, [2]string{"Profile", cell(p.Name) + "@" + cell(p.Version)}, [2]string{"Profile digest", cell(p.Digest)})
	}
	for _, p := range d.Policies {
		rows = append(rows, [2]string{"Policy", cell(p.Name) + "@" + cell(p.Version)}, [2]string{"Policy digest", cell(p.Digest)})
	}
	date := d.EvaluationDate
	if d.DateOverridden {
		date += " (set with --date; not the day of the scan)"
	}
	rows = append(rows, [][2]string{
		{"Engine", cell(d.Engine + " " + d.EngineVersion)}, {"Evaluation date", cell(date)},
		{"Context digest", cell(d.ContextDigest)},
		{"Result digest", cell(d.ResultDigest)},
		{"Cryptographic assets", fmt.Sprintf("%d resolved, %d unresolved", resolved, unresolved)},
		{"Findings", fmt.Sprintf("critical %d, high %d, medium %d, low %d, info %d",
			counts["critical"], counts["high"], counts["medium"], counts["low"], counts["info"])},
		{"Uses marked as test code", testSummary(d.Context)},
	}...)
	for _, r := range rows {
		fmt.Fprintf(&b, "| %s | %s |\n", r[0], r[1])
	}

	renderContext(&b, &d)

	b.WriteString("\n## Findings\n\nSorted by severity, then deadline. No deadline means that the source names no date: act now for medium and above, informational for low and info.\n\n")
	if len(fs) == 0 {
		b.WriteString("No findings.\n")
	} else {
		if acceptanceShown(fs) {
			b.WriteString("| Severity | Criticality | Deadline | Rule | Asset | Locations | Message | Source | Acceptance |\n")
			b.WriteString("|---|---|---|---|---|---|---|---|---|\n")
			for _, f := range fs {
				fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s | %s | %s |\n",
					cell(f.Severity), cell(f.Criticality), cell(f.Deadline), cell(f.RuleID), cell(f.AssetName),
					locs(f.Locations, 5), orDash(mdtext.Text(f.Message)), cell(f.Source), acceptanceCell(f.Acceptance))
			}
		} else {
			b.WriteString("| Severity | Criticality | Deadline | Rule | Asset | Locations | Message | Source |\n")
			b.WriteString("|---|---|---|---|---|---|---|---|\n")
			for _, f := range fs {
				fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s | %s |\n",
					cell(f.Severity), cell(f.Criticality), cell(f.Deadline), cell(f.RuleID), cell(f.AssetName),
					locs(f.Locations, 5), orDash(mdtext.Text(f.Message)), cell(f.Source))
			}
		}
	}

	if len(d.Roadmap) > 0 {
		b.WriteString("\n")
		b.Write(bytes.TrimSpace(d.Roadmap))
		b.WriteString("\n")
	}

	b.WriteString("\n## Unresolved usages\n\nThe algorithm could not be determined statically. pqtrail does not guess; review these by hand.\n\n")
	n := 0
	for _, a := range d.Assets {
		if a.Resolved {
			continue
		}
		for _, l := range a.Locations {
			if n == 0 {
				b.WriteString("| Location | API | Primitive |\n|---|---|---|\n")
			}
			n++
			api := l.API
			if api == "" {
				api = a.API
			}
			fmt.Fprintf(&b, "| %s | %s | %s |\n", place(l), cell(api), cell(a.Primitive))
		}
	}
	if n == 0 {
		b.WriteString("None.\n")
	}

	renderTestUses(&b, &d)

	b.WriteString("\n## Inventory\n\n| Asset | Primitive | Occurrences |\n|---|---|---|\n")
	for _, a := range d.Assets {
		if !a.Resolved {
			continue
		}
		fmt.Fprintf(&b, "| %s | %s | %s |\n", cell(a.Name), cell(a.Primitive), locs(a.Locations, 3))
	}

	b.WriteString("\n## Scan coverage\n\n")
	for _, c := range d.Coverage {
		fmt.Fprintf(&b, "- %s\n", orDash(mdtext.Text(c))) // in full: skipped paths
	}
	if len(d.Coverage) == 0 {
		b.WriteString("- Not reported by the scanner.\n")
	}

	b.WriteString("\n## Measurement limits\n\n")
	for _, l := range d.Limits {
		fmt.Fprintf(&b, "- %s\n", strings.ReplaceAll(l, "\n", " "))
	}
	if len(d.Limits) == 0 {
		b.WriteString("- None stated.\n")
	}
	return b.Bytes()
}
