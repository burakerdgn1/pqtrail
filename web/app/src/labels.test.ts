import { describe, expect, it } from "vitest";
import { t } from "./i18n";
import {
  countAssetResolutions,
  findingStatusLabel,
  historyChangeLabel,
  merklePanelCopy,
} from "./labels";

describe("labels", () => {
  it("does not use the resolved history label for change unverified", () => {
    expect(historyChangeLabel("en", "unverified")).not.toBe(t("en", "changeResolved"));
    expect(historyChangeLabel("de", "unverified")).not.toBe(t("de", "changeResolved"));
    expect(historyChangeLabel("en", "unverified")).toBe("Could not be verified");
    expect(historyChangeLabel("de", "unverified")).toBe("Konnte nicht verifiziert werden");
  });

  it("shows finding status unverified as could not be verified", () => {
    expect(findingStatusLabel("en", "unverified")).toBe("Could not be verified");
    expect(findingStatusLabel("de", "unverified")).toBe("Konnte nicht verifiziert werden");
    expect(findingStatusLabel("en", "unverified")).not.toBe(t("en", "resolvedStatus"));
  });

  it("does not count an unresolved asset as resolved", () => {
    const counts = countAssetResolutions([
      { resolution: "resolved" },
      { resolution: "unresolved" },
      { resolution: "" },
    ]);
    expect(counts.resolved).toBe(1);
    expect(counts.unresolved).toBe(2);
  });

  it("says roots match only when merkle-inclusion passed", () => {
    const equal = { computedRoot: "abc", checkpointRoot: "abc", leafHash: "leaf" };
    expect(merklePanelCopy("en", equal, "passed").roots).toBe(t("en", "rootsMatch"));
    expect(merklePanelCopy("en", equal, "failed").roots).not.toBe(t("en", "rootsMatch"));
    expect(merklePanelCopy("en", equal, "unchecked").roots).not.toBe(t("en", "rootsMatch"));
    expect(merklePanelCopy("en", { ...equal, leafHash: "" }, "passed").leaf).toMatch(/not bound/i);
  });
});
