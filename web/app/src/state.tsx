import { createContext, useContext, useMemo, useState, type ReactNode } from "react";
import type { Lang } from "./i18n";
import type { VerifyResult } from "./verify";

type Theme = "light" | "dark";

type Ctx = {
  lang: Lang;
  setLang: (l: Lang) => void;
  theme: Theme;
  setTheme: (t: Theme) => void;
  verified: VerifyResult | null;
  setVerified: (v: VerifyResult | null) => void;
  projectId: string;
  setProjectId: (id: string) => void;
  packageText: string;
  setPackageText: (text: string) => void;
};

const StateCtx = createContext<Ctx | null>(null);

export function StateProvider({ children }: { children: ReactNode }) {
  const [lang, setLang] = useState<Lang>("en");
  const [theme, setTheme] = useState<Theme>("light");
  const [verified, setVerified] = useState<VerifyResult | null>(null);
  const [projectId, setProjectId] = useState("");
  const [packageText, setPackageText] = useState("");
  const value = useMemo(
    () => ({
      lang,
      setLang,
      theme,
      setTheme,
      verified,
      setVerified,
      projectId,
      setProjectId,
      packageText,
      setPackageText,
    }),
    [lang, theme, verified, projectId, packageText],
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
