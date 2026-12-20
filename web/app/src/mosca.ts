export type MoscaView = { x: number; y: number; z: number; atRisk: boolean };

export const moscaDefaults = { x: 5, y: 3, z: 4, threatYear: 2030 } as const;

const classical = new Set(["signature", "pke", "kem", "key-agree", "keyagree", "dh", "mqv"]);

export function moscaFor(primitive: string): MoscaView | null {
  if (!classical.has(primitive.toLowerCase())) {
    return null;
  }
  const { x, y, z } = moscaDefaults;
  return { x, y, z, atRisk: x + y > z };
}

export function moscaBars(m: MoscaView): { need: number; have: number; needPct: number; havePct: number } {
  const need = m.x + m.y;
  const have = m.z;
  const scale = Math.max(need, have, 1);
  return {
    need,
    have,
    needPct: (need / scale) * 100,
    havePct: (have / scale) * 100,
  };
}
