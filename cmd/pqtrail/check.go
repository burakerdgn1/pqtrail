package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"pqtrail/internal/approval"
	"pqtrail/internal/cbom"
	bomcontext "pqtrail/internal/context"
	"pqtrail/internal/evalset"
	"pqtrail/internal/evidence"
	"pqtrail/internal/report"
	"pqtrail/internal/roadmap"
)

// checkedEvaluation compares the signed evaluation predicate with the
// evaluation artifact. Signatures only prove who made a statement; a producer
// can sign counts that its own artifact contradicts (review-F2 A1). The set is
// nil if the bundle carries no artifact.
func checkedEvaluation(ver *evidence.Verified) (*evidence.EvaluationPredicate, *evalset.Set, error) {
	st := ver.Statements[evidence.EntryEvaluation]
	if st == nil {
		return nil, nil, errors.New("no evaluation statement")
	}
	var p evidence.EvaluationPredicate
	if err := st.DecodePredicate(&p); err != nil {
		return nil, nil, fmt.Errorf("evaluation predicate: %w", err)
	}
	if len(p.Evaluations) == 0 {
		return nil, nil, errors.New("the signed evaluation statement contains no policy evaluation")
	}
	raw, ok := ver.Artifacts[evidence.EntryEvaluation]
	if !ok {
		return &p, nil, nil
	}
	set, err := evalset.Parse(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("evaluation artifact: %w", err)
	}
	if err := checkSet(set, &p); err != nil {
		return nil, nil, err
	}
	if got := set.Results[0].CBOMDigest; got != ver.CBOMDigest {
		return nil, nil, fmt.Errorf("evaluation artifact is about CBOM %s, the bundle is about %s", got, ver.CBOMDigest)
	}
	return &p, set, nil
}

// reproduceReport renders the report again from the verified CBOM and the
// reproduced evaluation and compares it with the signed one (review-F2 A2).
func reproduceReport(ver *evidence.Verified, out *evalset.Outcome, pred *evidence.EvaluationPredicate, policyRoot, trustRoot string, v *evidence.Verifier, stdout io.Writer) error {
	var cp evidence.CBOMPredicate
	if err := ver.Statements[evidence.EntryCBOM].DecodePredicate(&cp); err != nil {
		return fmt.Errorf("cbom predicate: %w", err)
	}
	var rp evidence.ReportPredicate
	if err := ver.Statements[evidence.EntryReport].DecodePredicate(&rp); err != nil {
		return fmt.Errorf("report predicate: %w", err)
	}
	if rp.Generator.Version != version {
		fmt.Fprintf(stdout, "WARNING report: made by pqtrail %s, this is %s; the report text was not reproduced\n", safe(rp.Generator.Version), version)
		return nil
	}
	signed, ok := ver.Artifacts[evidence.EntryReport]
	if !ok {
		fmt.Fprintln(stdout, "WARNING report: the bundle carries no report artifact; the report text was not reproduced")
		return nil
	}
	file, err := out.Set.ContextFile()
	if err != nil {
		return err
	}
	rm, err := roadmap.Build(out.BOM, out.Set.Results, out.Assets, pred.EvaluationDate)
	if err != nil {
		return err
	}
	a := &Artifacts{Target: cp.Target, Commit: cp.Commit, CBOMDigest: ver.CBOMDigest, Eval: out, Roadmap: rm}
	var keys []findingKey
	var din approval.Input
	if len(ver.Decisions) > 0 {
		var err error
		keys, err = findingKeys(policyRoot, out.BOM, out.Set.Results)
		if err != nil {
			return err
		}
		din, err = decisionInput(ver, trustRoot, v)
		if err != nil {
			return err
		}
	}
	// Whether the context came from a file is not signed, so both are tried.
	for _, f := range []*bomcontext.File{nil, file} {
		data := reportData(a, scanConfig{dateOverridden: pred.DateOverridden, context: f})
		if len(ver.Decisions) > 0 {
			if err := applyDecisions(&data, keys, din, stdout); err != nil {
				return err
			}
		}
		if bytes.Equal(report.Render(data), signed) {
			fmt.Fprintln(stdout, "OK report: rendering the report again gives the signed text")
			return nil
		}
	}
	return errors.New("the signed report differs from the report that this CBOM and evaluation produce")
}

// contextSummary describes the applied operator context in one line.
func contextSummary(set *evalset.Set) (string, error) {
	f, err := set.ContextFile()
	if err != nil {
		return "", err
	}
	none := 0
	for _, r := range f.Rules {
		if r.Criticality == bomcontext.CriticalityNone {
			none++
		}
	}
	return fmt.Sprintf("threat year %d, default criticality %s, %d rules (%d set criticality none)",
		bomcontext.ThreatYear(f), f.Defaults.Criticality, len(f.Rules), none), nil
}

// skipped returns the scanner's coverage lines for verify's output.
func skipped(raw []byte) []string {
	b, err := cbom.Parse(raw)
	if err != nil {
		return nil
	}
	return coverage(b)
}
