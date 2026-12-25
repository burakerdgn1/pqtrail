import { verifiedForPackage } from "./package";
import type { VerifyResult } from "./verify";

/** The API package the screens read. digest is empty until its bytes are hashed. */
export type ScreenPackage = { projectId: string; scanId: string; text: string; digest: string };

/** One verifier result with the digest of the text the verifier was given. */
export type VerifyRecord = { projectId: string; scanId: string; digest: string; result: VerifyResult };

export type EvidenceState = { screen: ScreenPackage; record: VerifyRecord | null };

export type EvidenceAction =
  | { type: "project"; projectId: string }
  | { type: "package"; projectId: string; scanId: string; text: string }
  | { type: "digest"; text: string; digest: string }
  | { type: "verified"; record: VerifyRecord };

export const emptyEvidence: EvidenceState = {
  screen: { projectId: "", scanId: "", text: "", digest: "" },
  record: null,
};

export function evidenceReducer(state: EvidenceState, action: EvidenceAction): EvidenceState {
  const { screen } = state;
  switch (action.type) {
    case "project":
      if (action.projectId === screen.projectId) return state;
      return { screen: { ...emptyEvidence.screen, projectId: action.projectId }, record: null };
    case "package":
      if (action.projectId !== screen.projectId) return state;
      if (action.scanId === screen.scanId && action.text === screen.text) return state;
      return {
        screen: { projectId: action.projectId, scanId: action.scanId, text: action.text, digest: "" },
        record: null,
      };
    case "digest":
      if (action.text !== screen.text) return state;
      return { ...state, screen: { ...screen, digest: action.digest } };
    case "verified":
      // A late result, or one for a dropped or demo package, is not about this screen.
      return recordFits(screen, action.record) ? { ...state, record: action.record } : state;
  }
}

function recordFits(screen: ScreenPackage, record: VerifyRecord): boolean {
  return (
    screen.text !== "" &&
    screen.digest !== "" &&
    record.digest === screen.digest &&
    record.projectId === screen.projectId &&
    record.scanId === screen.scanId
  );
}

/** The result the seal may show: null unless it was made from the bytes on screen. */
export function verifiedForScreen({ screen, record }: EvidenceState): VerifyResult | null {
  return verifiedForPackage(screen.text, record && recordFits(screen, record) ? record.result : null);
}

export async function packageDigest(text: string): Promise<string> {
  // TextEncoder maps a lone surrogate to U+FFFD, so two texts would share one digest.
  if (/[\ud800-\udfff]/u.test(text)) {
    throw new Error("package text is not valid Unicode");
  }
  const hash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return "sha256:" + [...new Uint8Array(hash)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
