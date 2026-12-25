import { createContext, useContext, useEffect, useMemo, useReducer, useState, type Dispatch, type ReactNode } from "react";
import { packageRows, type PackageRows } from "./compare";
import {
  emptyEvidence,
  evidenceReducer,
  packageDigest,
  verifiedForScreen,
  type EvidenceAction,
  type EvidenceState,
  type ScreenPackage,
} from "./evidence";
import type { Lang } from "./i18n";
import type { VerifyResult } from "./verify";

type Theme = "light" | "dark";

type Ctx = {
  lang: Lang;
  setLang: (l: Lang) => void;
  theme: Theme;
  setTheme: (t: Theme) => void;
  /** The package the screens show. It comes from the API. */
  screen: ScreenPackage;
  /** The browser's result for exactly those bytes, or null. */
  verified: VerifyResult | null;
  /** Rows of the verified package, or null. API rows are compared with these. */
  rows: PackageRows | null;
  dispatchEvidence: Dispatch<EvidenceAction>;
};

const StateCtx = createContext<Ctx | null>(null);

export function StateProvider({
  children,
  initialEvidence = emptyEvidence,
}: {
  children: ReactNode;
  initialEvidence?: EvidenceState;
}) {
  const [lang, setLang] = useState<Lang>("en");
  const [theme, setTheme] = useState<Theme>("light");
  const [evidence, dispatchEvidence] = useReducer(evidenceReducer, initialEvidence);
  const { text } = evidence.screen;
  useEffect(() => {
    if (!text) return;
    packageDigest(text)
      .then((digest) => dispatchEvidence({ type: "digest", text, digest }))
      .catch(() => undefined); // no digest: the seal stays off
  }, [text]);
  const verified = useMemo(() => verifiedForScreen(evidence), [evidence]);
  const rows = useMemo(() => (verified?.ok === true ? packageRows(text) : null), [verified, text]);
  const value = useMemo(
    () => ({
      lang,
      setLang,
      theme,
      setTheme,
      screen: evidence.screen,
      verified,
      rows,
      dispatchEvidence,
    }),
    [lang, theme, evidence.screen, verified, rows],
  );
  return <StateCtx.Provider value={value}>{children}</StateCtx.Provider>;
}

export function useApp(): Ctx {
  const ctx = useContext(StateCtx);
  if (!ctx) {
    throw new Error("StateProvider missing");
  }
  return ctx;
}
