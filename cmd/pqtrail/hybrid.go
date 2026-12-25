package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"pqtrail/internal/discover/tlsscan"
	"pqtrail/internal/policy"
)

func cmdHybrid(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("hybrid", flag.ContinueOnError)
	targets := fs.String("tls-targets", "", "allowlist of TLS servers that may be contacted (pqtrail-targets/v0.1)")
	policyRoot := fs.String("policy-root", locatePolicyRoot(), "directory containing policy bundles")
	tlsPolicy := fs.String("policy", tlsscan.DefaultTLSPolicy.String(), "version of tr-02102-2 that judges the negotiated group")
	date := fs.String("date", time.Now().UTC().Format("2006-01-02"), "evaluation date (UTC)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageError{"unexpected arguments"}
	}
	if *targets == "" {
		return usageError{"--tls-targets is required"}
	}
	ref, err := policy.ParseRef(*tlsPolicy)
	if err != nil {
		return usageError{err.Error()}
	}
	if ref.Name != tlsscan.DefaultTLSPolicy.Name {
		return usageError{"--policy takes a version of " + tlsscan.DefaultTLSPolicy.Name + ", for example " + tlsscan.DefaultTLSPolicy.String()}
	}
	if *policyRoot == "" {
		return fmt.Errorf("policy directory not found next to the pqtrail binary; pass --policy-root or set PQTRAIL_POLICY_ROOT")
	}
	allow, err := loadAllowlist(*targets, "")
	if err != nil {
		return err
	}
	checks, err := tlsscan.VerifyHybrid(ctx, allow, tlsscan.Options{})
	if err != nil {
		return err
	}
	for _, h := range checks {
		fmt.Fprintf(stdout, "hybrid %s\n  group %s status %s negotiated %s\n  classical %s status %s negotiated %s\n  certificate signature %s\n  finding %s\n",
			safe(h.Location), safe(h.OfferedHybrid), safe(h.HybridStatus), safe(emptyNone(h.NegotiatedHybrid)),
			safe(h.OfferedClassical), safe(h.ClassicalStatus), safe(emptyNone(h.NegotiatedClassical)),
			safe(emptyNone(h.CertSignature)), safe(h.HybridFinding))
		if h.Note != "" {
			fmt.Fprintf(stdout, "  note %s\n", safe(h.Note))
		}
		mapped := tlsscan.HybridPolicyRules(h, ref)
		for _, id := range mapped {
			fmt.Fprintf(stdout, "  policy %s\n", safe(id))
		}
		evaluated, err := tlsscan.EvaluateHybrid(ctx, *policyRoot, ref, h, *date)
		if err != nil {
			return err
		}
		if len(evaluated) == 0 {
			fmt.Fprintf(stdout, "  evaluated none\n")
		}
		for _, f := range evaluated {
			fmt.Fprintf(stdout, "  evaluated %s %s\n", safe(f.RuleID), safe(f.Severity))
		}
		for _, want := range mapped {
			if !slices.ContainsFunc(evaluated, func(f policy.Finding) bool { return f.RuleID == want }) {
				return fmt.Errorf("hybrid evaluation missing mapped rule %s", want)
			}
		}
		if strings.Contains(strings.ToLower(h.Note), "quantum-safe") || strings.Contains(strings.ToLower(h.Note), "quantum safe") {
			return fmt.Errorf("hybrid check wrote a quantum-safe conclusion")
		}
	}
	return nil
}

func emptyNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}
