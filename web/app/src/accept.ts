import type { VerifyResult } from "./verify";

export type AcceptanceInput = {
  status: string;
  fingerprint: string;
};

export type AcceptanceView = {
  server: string;
  browser: "unverified" | "valid" | "invalid" | "none";
};

export function acceptanceView(
  finding: AcceptanceInput,
  verified: VerifyResult | null,
  packageAccepted = false,
): AcceptanceView {
  if (finding.status !== "accepted" && !packageAccepted) {
    return { server: finding.status, browser: "none" };
  }
  if (!verified || verified.ok !== true) {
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
  return { server: finding.status, browser: match.valid ? "valid" : "invalid" };
}
