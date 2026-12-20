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
});
