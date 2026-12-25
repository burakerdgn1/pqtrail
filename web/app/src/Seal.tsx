import { t, type Lang } from "./i18n";
import { warningNote, type VerifyResult } from "./verify";

export type SealState = "unverified" | "verified" | "failed";

export function sealState(verified: VerifyResult | null): SealState {
  if (!verified) return "unverified";
  if (verified.ok !== true) return "failed";
  if (!Array.isArray(verified.checks) || !Array.isArray(verified.decisionResults)) {
    return "failed";
  }
  const names = ["ed25519", "ml-dsa-65", "merkle-inclusion", "checkpoint", "witness-time", "trust-chain", "decision-validity"];
  if (verified.checks.length !== names.length || names.some((name, i) => verified.checks?.[i]?.name !== name)) {
    return "failed";
  }
  if (verified.checks.some((c) => c.result === "failed")) {
    return "failed";
  }
  if (verified.checks.some((c) => c.result !== "passed")) {
    return "unverified";
  }
  return "verified";
}

export function witnessLine(lang: Lang, verified: VerifyResult | null): string {
  if (!verified || !verified.ok) {
    return t(lang, "timeNotVerified");
  }
  const witness = verified.witnesses?.[0];
  if (verified.time && witness) {
    return t(lang, "witnessTime") + ": " + witness.name + " · " + verified.time;
  }
  if (verified.time) {
    return t(lang, "selfDeclared") + ": " + verified.time;
  }
  return t(lang, "selfDeclaredNoTime");
}

export function hybridLine(lang: Lang, verified: VerifyResult | null): string {
  const ed = verified?.checks?.find((c) => c.name === "ed25519");
  const ml = verified?.checks?.find((c) => c.name === "ml-dsa-65");
  if (!ed || !ml) {
    return t(lang, "hybridUnknown");
  }
  if (ed.result === "passed" && ml.result === "passed") {
    return t(lang, "hybridPassed");
  }
  if (ed.result === "failed" && ml.result === "failed") {
    return t(lang, "hybridFailed");
  }
  if (ed.result === "failed") {
    return t(lang, "ed25519Failed");
  }
  if (ml.result === "failed") {
    return t(lang, "mldsaFailed");
  }
  return t(lang, "hybridUnknown");
}

function Mark({ kind }: { kind: "passed" | "failed" | "unchecked" | "pending" | "verified" | "unverified" }) {
  if (kind === "passed" || kind === "verified") {
    return (
      <svg className="mark" viewBox="0 0 16 16" aria-hidden="true">
        <rect x="1.5" y="1.5" width="13" height="13" fill="none" stroke="currentColor" strokeWidth="1.5" />
        <path d="M4 8.2 6.6 11 12 4.8" fill="none" stroke="currentColor" strokeWidth="1.6" />
      </svg>
    );
  }
  if (kind === "failed") {
    return (
      <svg className="mark" viewBox="0 0 16 16" aria-hidden="true">
        <rect x="1.5" y="1.5" width="13" height="13" fill="none" stroke="currentColor" strokeWidth="1.5" />
        <path d="M5 5 11 11 M11 5 5 11" fill="none" stroke="currentColor" strokeWidth="1.6" />
      </svg>
    );
  }
  if (kind === "pending") {
    return (
      <svg className="mark" viewBox="0 0 16 16" aria-hidden="true">
        <circle cx="8" cy="8" r="5.5" fill="none" stroke="currentColor" strokeWidth="1.5" strokeDasharray="2 2" />
      </svg>
    );
  }
  return (
    <svg className="mark" viewBox="0 0 16 16" aria-hidden="true">
      <circle cx="8" cy="8" r="5.5" fill="none" stroke="currentColor" strokeWidth="1.5" />
    </svg>
  );
}

export function EvidenceSeal({
  lang,
  verified,
  compact,
}: {
  lang: Lang;
  verified: VerifyResult | null;
  compact?: boolean;
}) {
  const state = sealState(verified);
  const source =
    state === "verified" ? t(lang, "verified") : state === "failed" ? t(lang, "verifyFailed") : t(lang, "unverified");
  const mark = state === "verified" ? "verified" : state === "failed" ? "failed" : "unverified";
  return (
    <div className={"seal seal-" + state + (compact ? " seal-compact" : "")} role="status">
      <div className="seal-mark">
        <Mark kind={mark} />
      </div>
      <div className="seal-body">
        <div className="seal-source">
          {source}
          {warningNote(verified, lang)}
        </div>
        <div className="seal-hybrid">{hybridLine(lang, verified)}</div>
        <div className="seal-time">{witnessLine(lang, verified)}</div>
      </div>
    </div>
  );
}

/** Marks API data that does not equal the package verified in this browser. */
export function ServerData({ lang }: { lang: Lang }) {
  return <span className="server-data">{t(lang, "serverData")}</span>;
}

export function StatusMark({
  result,
  lang,
}: {
  result: "passed" | "failed" | "unchecked" | "pending" | string;
  lang: Lang;
}) {
  const kind = result === "passed" || result === "failed" || result === "unchecked" ? result : "pending";
  const label =
    kind === "passed"
      ? t(lang, "passed")
      : kind === "failed"
        ? t(lang, "failed")
        : kind === "unchecked"
          ? t(lang, "notChecked")
          : t(lang, "pending");
  return (
    <span className={"status status-" + kind}>
      <Mark kind={kind} />
      <span>{label}</span>
    </span>
  );
}
