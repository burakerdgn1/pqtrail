export type GraphNode = { id: string; label: string; kind: "file" | "asset" | "other" };
export type GraphEdge = { from: string; to: string };
export type GraphModel = { nodes: GraphNode[]; edges: GraphEdge[] };

export type CBOMDoc = {
  components?: { "bom-ref"?: string; name?: string; type?: string }[];
  dependencies?: { ref?: string; dependsOn?: string[] }[];
};

export type AssetLike = {
  stableId: string;
  name: string;
  occurrences: { location: string; line: number; snippetDigest: string }[];
};

export function graphFromCBOM(cbom: CBOMDoc): GraphModel {
  const nodes = new Map<string, GraphNode>();
  for (const c of cbom.components ?? []) {
    const id = c["bom-ref"] ?? "";
    if (!id) continue;
    nodes.set(id, { id, label: c.name || id, kind: kindOf(id, c.type) });
  }
  const edges: GraphEdge[] = [];
  for (const dep of cbom.dependencies ?? []) {
    const from = dep.ref ?? "";
    if (!from) continue;
    if (!nodes.has(from)) {
      nodes.set(from, { id: from, label: from, kind: kindOf(from) });
    }
    for (const to of dep.dependsOn ?? []) {
      if (!nodes.has(to)) {
        nodes.set(to, { id: to, label: to, kind: kindOf(to) });
      }
      if (from.startsWith("file:") || to.startsWith("crypto:")) {
        edges.push({ from, to });
      }
    }
  }
  return { nodes: [...nodes.values()], edges };
}

export function graphFromAssets(assets: AssetLike[]): GraphModel {
  const nodes = new Map<string, GraphNode>();
  const edges: GraphEdge[] = [];
  for (const asset of assets) {
    nodes.set(asset.stableId, { id: asset.stableId, label: asset.name, kind: "asset" });
    for (const occ of asset.occurrences) {
      const file = "file:" + occ.location;
      if (!nodes.has(file)) {
        nodes.set(file, { id: file, label: occ.location, kind: "file" });
      }
      edges.push({ from: file, to: asset.stableId });
    }
  }
  return { nodes: [...nodes.values()], edges };
}

export function visibleWindow(model: GraphModel, limit: number): GraphModel {
  if (model.nodes.length <= limit) {
    return model;
  }
  const keep = new Set(model.nodes.slice(0, limit).map((n) => n.id));
  return {
    nodes: model.nodes.filter((n) => keep.has(n.id)),
    edges: model.edges.filter((e) => keep.has(e.from) && keep.has(e.to)),
  };
}

export function graphWindow(model: GraphModel, limit: number): { view: GraphModel; truncated: boolean } {
  return { view: visibleWindow(model, limit), truncated: model.nodes.length > limit };
}

function kindOf(id: string, type?: string): GraphNode["kind"] {
  if (id.startsWith("file:") || type === "file") return "file";
  if (id.startsWith("crypto:") || type === "cryptographic-asset") return "asset";
  return "other";
}
