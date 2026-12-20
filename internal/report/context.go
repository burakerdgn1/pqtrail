package report

import (
	"bytes"
	"fmt"
	"strconv"

	bomcontext "pqtrail/internal/context"
)

// Limits of the lists in the context sections; what is left out is counted.
const (
	maxRules    = 50
	maxTestUses = 50
)

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func years(v *int) string {
	if v == nil {
		return "—"
	}
	return strconv.Itoa(*v)
}

// count returns "1 use", "2 uses".
func count(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

func has(n int) string {
	if n == 1 {
		return "has"
	}
	return "have"
}

// treatments counts the marked uses by what was done with them.
func treatments(a *bomcontext.Analysis) (n [3]int) {
	for _, u := range a.TestUses {
		n[u.Treatment]++
	}
	return n
}

func testSummary(a *bomcontext.Analysis) string {
	if a == nil {
		return "—"
	}
	return fmt.Sprintf("%d, %d of them treated as test code; see \"Test code by path\"", len(a.TestUses), treatments(a)[bomcontext.TreatedAsTest])
}

// renderContext shows the context that was applied, so a reader need not
// decode evaluation.json to see what lowered or raised the findings.
func renderContext(b *bytes.Buffer, d *Data) {
	b.WriteString("\n## Evaluation context\n\n")
	a := d.Context
	if a == nil {
		b.WriteString("Not reported.\n")
		return
	}
	f := a.File
	if d.ContextGiven {
		b.WriteString("Supplied by the operator in a context file, which is not part of the scanned repository. Values the file leaves out are pqtrail's defaults. pqtrail does not check whether they suit this system.\n\n")
	} else {
		b.WriteString("No context file was given; these are pqtrail's defaults, not statements about this system.\n\n")
	}
	fmt.Fprintf(b, "| | |\n|---|---|\n| Assumed quantum threat year | %d |\n", *f.QuantumThreatYear)
	if o := f.Organization; o != nil {
		fmt.Fprintf(b, "| Sector | %s |\n| Protection need | %s |\n", cell(o.Sector), cell(o.ProtectionNeed))
	}
	fmt.Fprintf(b, "| Default criticality | %s |\n| Default data shelf life | %d years |\n| Default migration time | %d years |\n| Test code marks (testCode) | %s |\n",
		cell(f.Defaults.Criticality), *f.Defaults.DataShelfLifeYears, *f.Defaults.MigrationYears, cell(f.TestCode))

	b.WriteString("\n### Rules\n\n")
	if len(f.Rules) == 0 {
		b.WriteString("None.\n")
	} else {
		unmatched := len(a.UnmatchedRules())
		if unmatched > 0 {
			fmt.Fprintf(b, "%d of %d rules match no use and have no effect. Check their spelling: globs are case-sensitive paths from the repository root.\n\n", unmatched, len(f.Rules))
		}
		b.WriteString("Applied in this order; a later rule overrides what it sets.\n\n| # | Glob | Criticality | Data shelf life (years) | Migration (years) | Uses matched |\n|---|---|---|---|---|---|\n")
		for i, r := range f.Rules {
			if i == maxRules {
				fmt.Fprintf(b, "\n%d more rules are not shown, %d of them without a matching use; evaluation.json has all rules.\n", len(f.Rules)-i, zeros(a.RuleUses[i:]))
				break
			}
			uses := strconv.Itoa(a.RuleUses[i])
			if a.RuleUses[i] == 0 {
				uses = "0 (no match)"
			}
			fmt.Fprintf(b, "| %d | %s | %s | %s | %s | %s |\n", i+1, cell(r.Glob), cell(r.Criticality), years(r.DataShelfLifeYears), years(r.MigrationYears), uses)
		}
	}

	b.WriteString("\n### Criticality none\n\n")
	var rule, path, def, mixed int
	for _, w := range a.None {
		switch w {
		case bomcontext.NoneReason{Rule: true}:
			rule++
		case bomcontext.NoneReason{Path: true}:
			path++
		case bomcontext.NoneReason{Default: true}:
			def++
		default:
			mixed++
		}
	}
	n := len(a.None)
	if n == 0 {
		b.WriteString("No asset has criticality none.\n")
		return
	}
	fmt.Fprintf(b, "%s %s criticality none, which lowers findings. Reason, by number of assets: operator rule %d, path that looks like test code %d, default criticality %d, different reasons for different uses %d.\n",
		count(n, "asset"), has(n), rule, path, def, mixed)
}

func zeros(v []int) int {
	n := 0
	for _, x := range v {
		if x == 0 {
			n++
		}
	}
	return n
}

// renderTestUses lists the uses whose path marks them as test code and what
// that did. The scanned repository chooses its paths, so the reader must be
// able to see where they lowered a criticality.
func renderTestUses(b *bytes.Buffer, d *Data) {
	b.WriteString("\n## Test code by path\n\n")
	a := d.Context
	if a == nil {
		b.WriteString("Not reported.\n")
		return
	}
	if len(a.TestUses) == 0 {
		b.WriteString("No use is in a file whose path looks like test code.\n")
		return
	}
	n := treatments(a)
	fmt.Fprintf(b, "%s of cryptography: the folder or file name looks like test or example code (for example a folder fixtures or .spec. in the file name). "+
		"The scanned repository chooses these names, so they prove nothing. Such locations carry the mark \"%s\" in all tables.\n\n", count(len(a.TestUses), "use"), testMark[1:])
	if k := n[bomcontext.TreatedAsTest]; k > 0 {
		fmt.Fprintf(b, "- %d treated as test code because of the path alone: criticality none, and left out where the same asset also has uses with a higher criticality. "+
			"This criticality was derived from the path; it is neither a default nor a statement by the operator about these uses. ", k)
		if d.ContextGiven {
			b.WriteString("The context file enables this with \"testCode\": \"none\".\n")
		} else {
			b.WriteString("No context file was given; with one, this happens only if it sets \"testCode\": \"none\".\n")
		}
	}
	if k := n[bomcontext.TreatedByRule]; k > 0 {
		fmt.Fprintf(b, "- %d matched by a rule of the context file: the rules apply, the path had no effect.\n", k)
	}
	if k := n[bomcontext.TreatedAsProduction]; k > 0 {
		fmt.Fprintf(b, "- %d treated as production code: the path had no effect, because testCode is \"production\".\n", k)
	}
	b.WriteString("\n| Location | Asset | Treated as |\n|---|---|---|\n")
	names := map[bomcontext.Treatment]string{bomcontext.TreatedAsTest: "test code, criticality none",
		bomcontext.TreatedByRule: "operator rule", bomcontext.TreatedAsProduction: "production code"}
	for i, u := range a.TestUses {
		if i == maxTestUses {
			fmt.Fprintf(b, "\n%d more uses are not shown, %d of them treated as test code; cbom.json marks all of them with pqtrail:context=test.\n",
				len(a.TestUses)-i, max(0, n[bomcontext.TreatedAsTest]-i))
			break
		}
		fmt.Fprintf(b, "| %s | %s | %s |\n", place(Location{File: u.Location, Line: u.Line}), cell(u.AssetName), names[u.Treatment])
	}
}
