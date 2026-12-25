import type { DecisionResult, VerifyResult } from "./verify";

export type AcceptanceInput = {
  status: string;
  fingerprint: string;
};

/** "consumed" and "unmatched" pass, but they accept no finding of the package. */
export type DecisionState = "valid" | "invalid" | "consumed" | "unmatched";

export type AcceptanceView = {
  server: string;
  browser: DecisionState | "unverified" | "none";
};

export function decisionState(d: DecisionResult): DecisionState {
  if (!d.valid) return "invalid";
  if (d.note === undefined) return "valid";
  return d.note === "consumed: action already applied" ? "consumed" : "unmatched";
}

/** rowMatches: the API row equals the verified package's row (compare.ts). */
export function acceptanceView(
  finding: AcceptanceInput,
  verified: VerifyResult | null,
  packageAccepted = false,
  rowMatches = false,
): AcceptanceView {
  if (finding.status !== "accepted" && !packageAccepted) {
    return { server: finding.status, browser: "none" };
  }
  if (!verified || verified.ok !== true || !rowMatches) {
    return { server: finding.status, browser: "unverified" };
  }
  if (!Array.isArray(verified.decisionResults)) {
    return { server: finding.status, browser: "unverified" };
  }
  const match = verified.decisionResults.find(
    (d) => d.kind === "risk-acceptance" && d.fingerprint === finding.fingerprint,
  );
  if (!match) {
    return { server: finding.status, browser: "unverified" };
  }
  return { server: finding.status, browser: decisionState(match) };
}
