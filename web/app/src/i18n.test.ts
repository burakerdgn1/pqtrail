import { describe, expect, it } from "vitest";
import { dict, t } from "./i18n";

describe("i18n", () => {
  it("keeps English and German keys aligned", () => {
    expect(Object.keys(dict.de).sort()).toEqual(Object.keys(dict.en).sort());
  });

  it("translates inventory headers and finding filter values", () => {
    expect(t("en", "colAsset")).toBe("Asset");
    expect(t("de", "colAsset")).toBe("Asset");
    expect(t("de", "colBomRef")).toBe("bom-ref");
    expect(t("de", "sevCritical")).toBe("kritisch");
    expect(t("en", "sevCritical")).toBe("critical");
    expect(t("de", "colPrimitive")).not.toBe("Primitive");
    expect(t("de", "colSource")).not.toBe("Source");
  });

  it("translates could-not-be-verified in English and German", () => {
    expect(t("en", "couldNotVerify")).toBe("Could not be verified");
    expect(t("de", "couldNotVerify")).toBe("Konnte nicht verifiziert werden");
  });

  it("labels server data that was not compared in English and German", () => {
    expect(t("en", "serverData")).toBe("server data, not verified");
    expect(t("de", "serverData")).toBe("Serverdaten, nicht geprüft");
  });

  it("names the decision notes in English and German", () => {
    expect(t("en", "noteConsumed")).toBe("consumed: action already applied");
    expect(t("de", "noteConsumed")).toBe("verbraucht: Aktion bereits ausgeführt");
    expect(t("en", "noteUnmatched")).toBe("unmatched: finding not in this scan");
    expect(t("de", "noteUnmatched")).toBe("nicht zugeordnet: Befund nicht in diesem Scan");
  });

  it("says a self-declaration without a date has no time", () => {
    expect(t("en", "selfDeclaredNoTime").toLowerCase()).toContain("self-declared");
    expect(t("en", "selfDeclaredNoTime").toLowerCase()).toContain("no time");
    expect(t("en", "selfDeclaredNoTime")).not.toContain("Witness time");
    expect(t("de", "selfDeclaredNoTime")).toContain("Selbst angegebene Zeit");
    expect(t("de", "selfDeclaredNoTime").toLowerCase()).toMatch(/keine zeit/);
    expect(t("de", "selfDeclaredNoTime")).not.toContain("Zeugenzeit");
  });
});
