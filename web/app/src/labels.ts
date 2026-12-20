import { t, type Lang } from "./i18n";

export function findingStatusLabel(lang: Lang, status: string): string {
  if (status === "accepted") return t(lang, "accepted");
  if (status === "expired") return t(lang, "expired");
  if (status === "resolved") return t(lang, "resolvedStatus");
  if (status === "unverified") return t(lang, "couldNotVerify");
  if (status === "open") return t(lang, "open");
  return t(lang, "couldNotVerify");
}

export function historyChangeLabel(lang: Lang, change: string): string {
  if (change === "new") return t(lang, "changeNew");
  if (change === "resolved") return t(lang, "changeResolved");
  return t(lang, "couldNotVerify");
}

export function countAssetResolutions(assets: { resolution: string }[]): {
  resolved: number;
  unresolved: number;
} {
  let resolved = 0;
  let unresolved = 0;
  for (const asset of assets) {
    if (asset.resolution === "resolved") {
      resolved += 1;
    } else {
      unresolved += 1;
    }
  }
  return { resolved, unresolved };
}

export function shortId(value: string): string {
  if (!value) return "—";
  if (value.length <= 18) return value;
  return value.slice(0, 8) + "…" + value.slice(-6);
}

export function merklePanelCopy(
  lang: Lang,
  path: { computedRoot: string; checkpointRoot: string; leafHash: string },
  merkleResult: string,
): { roots: string; leaf: string } {
  const leaf = path.leafHash ? t(lang, "leafBound") : t(lang, "leafUnbound");
  const equal = path.computedRoot !== "" && path.computedRoot === path.checkpointRoot;
  const roots = merkleResult === "passed" && equal ? t(lang, "rootsMatch") : t(lang, "rootsDiffer");
  return { roots, leaf };
}
