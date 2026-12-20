package roadmap

import (
	"bytes"
	"fmt"
	"strings"

	"pqtrail/internal/mdtext"
)

const (
	maxLocations = 5
	maxCellRunes = mdtext.MaxRunes // longer values are cut in Markdown; roadmap.json has them in full
)

// Markdown returns roadmap.md, a standalone document.
func Markdown(r *Roadmap) []byte { return render(r, "#", "pqtrail roadmap") }

// Section returns the same content as a "## Roadmap" section for the report
// (report.Data.Roadmap).
func Section(r *Roadmap) []byte { return render(r, "##", "Roadmap") }

var cell = mdtext.Cell

func locationCell(ls []Location) string {
	parts := make([]string, 0, maxLocations+1)
	for i, l := range ls {
		if i == maxLocations {
			parts = append(parts, fmt.Sprintf("+%d more", len(ls)-i))
			break
		}
		// Escaped one by one so a long path cannot cut off the rest.
		p := cell(l.Location)
		if l.Line > 0 {
			p = fmt.Sprintf("%s:%d", p, l.Line)
		}
		if l.TestCode {
			p += " (test code)"
		}
		parts = append(parts, p)
	}
	if len(parts) == 0 {
		return "—"
	}
	return strings.Join(parts, ", ")
}

func moscaCell(it *Item) string {
	m := it.Mosca
	switch {
	case it.MoscaUnknown:
		return "unknown (unresolved)"
	case m == nil:
		return "—"
	}
	if m.AtRisk {
		return fmt.Sprintf("at risk: %d + %d &gt; %d", m.X, m.Y, m.Z)
	}
	return fmt.Sprintf("ok: %d + %d ≤ %d", m.X, m.Y, m.Z)
}

func findingCell(fs []Finding) string {
	parts := make([]string, 0, len(fs))
	for _, f := range fs {
		s := cell(f.RuleID) + ": " + f.Severity
		if f.Deadline != "" {
			s += ", " + f.Deadline
		}
		parts = append(parts, s)
	}
	if len(parts) == 0 {
		return "no policy finding"
	}
	return strings.Join(parts, "; ")
}

func deadlineCell(deadline, date string) string {
	if deadline != "" && deadline < date {
		return cell(deadline) + " (passed)"
	}
	return cell(deadline)
}

func groupTitle(id string) string {
	switch id {
	case GroupNow:
		return "Act now"
	case GroupNoDeadline:
		return "No deadline"
	default:
		return "By " + id
	}
}

func render(r *Roadmap, level, title string) []byte {
	if r == nil {
		return nil
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s %s\n\n", level, title)

	names := make([]string, 0, len(r.Policies))
	for _, p := range r.Policies {
		names = append(names, cell(p.Name)+"@"+cell(p.Version))
	}
	policies := "—"
	if len(names) > 0 {
		policies = strings.Join(names, ", ")
	}
	fmt.Fprintf(&b, "| | |\n|---|---|\n| Evaluation date | %s |\n| Policies | %s |\n", r.EvaluationDate, policies)
	fmt.Fprintf(&b, "| CBOM digest | %s |\n| Context digest | %s |\n", cell(r.CBOMDigest), cell(r.ContextDigest))
	fmt.Fprintf(&b, "| Assets | %d in the CBOM, %d on the roadmap |\n| Findings | %d |\n| Mosca: at risk | %d |\n| Mosca: unknown | %d (unresolved assets that are or may be asymmetric; not counted as at risk) |\n\n",
		r.Summary.Assets, r.Summary.Items, r.Summary.Findings, r.Summary.MoscaAtRisk, r.Summary.MoscaUnknown)

	b.WriteString("Every asset with a policy finding and every quantum-vulnerable asset is listed once, under the earliest deadline over all policies. " +
		"Assets without a finding that are not quantum-vulnerable are not listed. " +
		"\"Act now\" means that the deadline of a finding of severity low or higher has passed or that a finding of severity medium or higher has none. " +
		"Findings of severity info never cause \"Act now\": they stay in the group of their year even after the deadline. " +
		"Mosca: data shelf life + migration time compared with the years left until the assumed quantum threat; " +
		"only for quantum-vulnerable assets (\"—\" for others, \"unknown\" if the algorithm is unresolved). " +
		"\"(test code)\" marks locations whose path looks like test code; the context decides whether that has an effect.\n")

	for _, g := range r.Groups {
		fmt.Fprintf(&b, "\n%s# %s (%d)\n\n", level, groupTitle(g.ID), len(g.Items))
		if len(g.Items) == 0 {
			b.WriteString("None.\n")
			continue
		}
		b.WriteString("| Asset | Deadline | Severity | Criticality | Mosca | Locations | Findings |\n|---|---|---|---|---|---|---|\n")
		for _, it := range g.Items {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s |\n",
				cell(it.AssetName), deadlineCell(it.Deadline, r.EvaluationDate), cell(it.Severity), cell(it.Criticality),
				moscaCell(&it), locationCell(it.Locations), findingCell(it.Findings))
		}
	}

	if len(r.Milestones) > 0 {
		fmt.Fprintf(&b, "\n%s# Organisational milestones\n\n", level)
		b.WriteString("Expectations towards the organisation, not derived from the CBOM; pqtrail does not check whether they are met.\n\n")
		b.WriteString("| Date | Milestone | Source |\n|---|---|---|\n")
		for _, m := range r.Milestones {
			d := m.Date
			if m.Passed {
				d += " (passed)"
			}
			fmt.Fprintf(&b, "| %s | %s | %s |\n", d, cell(m.Title),
				cell(m.Source.Document+" "+m.Source.Version+", "+m.Source.Section))
		}
	}
	return b.Bytes()
}
