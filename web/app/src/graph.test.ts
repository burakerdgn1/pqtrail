import { describe, expect, it } from "vitest";
import { graphFromCBOM, graphFromAssets, graphWindow, visibleWindow } from "./graph";

describe("graph", () => {
  it("builds file to crypto-asset edges from CBOM dependencies", () => {
    const g = graphFromCBOM({
      components: [
        { "bom-ref": "file:src/hash.js", name: "src/hash.js", type: "file" },
        { "bom-ref": "crypto:aa", name: "MD5", type: "cryptographic-asset" },
      ],
      dependencies: [{ ref: "file:src/hash.js", dependsOn: ["crypto:aa"] }],
    });
    expect(g.edges).toEqual([{ from: "file:src/hash.js", to: "crypto:aa" }]);
    expect(g.nodes.map((n) => n.id).sort()).toEqual(["crypto:aa", "file:src/hash.js"]);
  });

  it("falls back to occurrence locations when the package is unavailable", () => {
    const g = graphFromAssets([
      {
        stableId: "crypto:aa",
        name: "MD5",
        occurrences: [{ location: "src/hash.js", line: 2, snippetDigest: "" }],
      },
    ]);
    expect(g.edges).toEqual([{ from: "file:src/hash.js", to: "crypto:aa" }]);
  });

  it("reports truncation from the uncut node count", () => {
    const nodes = Array.from({ length: 41 }, (_, i) => ({
      "bom-ref": "file:f" + i,
      name: "f" + i,
      type: "file",
    }));
    const full = graphFromCBOM({ components: nodes, dependencies: [] });
    const cut = visibleWindow(full, 40);
    expect(cut.nodes.length).toBe(40);
    expect(graphWindow(full, 40).truncated).toBe(true);
    expect(graphWindow(full, 40).view.nodes.length).toBe(40);
  });
});
