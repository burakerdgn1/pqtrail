export const TOKEN_STORAGE_FORBIDDEN = "pqtrail.access_token";
const PKCE_KEY = "pqtrail.pkce";

export type PKCEState = { verifier: string; state: string };

let token: string | null = null;
let inflight: { code: string; promise: Promise<boolean> } | null = null;
const spentCodes = new Set<string>();

export function memoryToken(): string | null {
  return token;
}

export function setMemoryToken(value: string | null): void {
  token = value;
  if (value === null) {
    spentCodes.clear();
  }
}

export function storePKCE(storage: Storage, value: PKCEState): void {
  storage.setItem(PKCE_KEY, JSON.stringify(value));
}

export function readPKCE(storage: Storage): PKCEState | null {
  const raw = storage.getItem(PKCE_KEY);
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as PKCEState;
    if (!parsed.verifier || !parsed.state) return null;
    return parsed;
  } catch {
    return null;
  }
}

export function clearPKCE(storage: Storage): void {
  storage.removeItem(PKCE_KEY);
}

export async function challengeS256(verifier: string): Promise<string> {
  const bytes = new TextEncoder().encode(verifier);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return base64url(new Uint8Array(digest));
}

export function randomVerifier(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return base64url(bytes);
}

export function redirectURI(): string {
  return window.location.origin + "/";
}

export async function beginLogin(): Promise<void> {
  const verifier = randomVerifier();
  const state = randomVerifier();
  storePKCE(sessionStorage, { verifier, state });
  const challenge = await challengeS256(verifier);
  const q = new URLSearchParams({
    response_type: "code",
    client_id: "pqtrail-ui",
    redirect_uri: redirectURI(),
    code_challenge: challenge,
    code_challenge_method: "S256",
    state,
  });
  const disc = (await (await fetch("/idp/.well-known/openid-configuration")).json()) as {
    authorization_endpoint?: string;
  };
  if (!disc.authorization_endpoint) {
    throw new Error("authorization endpoint missing");
  }
  window.location.assign(disc.authorization_endpoint + "?" + q.toString());
}

export async function finishLogin(search: string): Promise<boolean> {
  const q = new URLSearchParams(search.startsWith("?") ? search.slice(1) : search);
  const code = q.get("code");
  const state = q.get("state");
  if (!code || !state) {
    return false;
  }
  if (spentCodes.has(code) && token) {
    return true;
  }
  if (inflight?.code === code) {
    return inflight.promise;
  }
  const promise = exchangeCode(code, state);
  inflight = { code, promise };
  try {
    return await promise;
  } finally {
    if (inflight?.promise === promise) {
      inflight = null;
    }
  }
}

async function exchangeCode(code: string, state: string): Promise<boolean> {
  const saved = readPKCE(sessionStorage);
  clearPKCE(sessionStorage);
  if (!saved || saved.state !== state) {
    throw new Error("pkce state mismatch");
  }
  const body = new URLSearchParams({
    grant_type: "authorization_code",
    client_id: "pqtrail-ui",
    code,
    redirect_uri: redirectURI(),
    code_verifier: saved.verifier,
  });
  const res = await fetch("/idp/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body,
  });
  if (!res.ok) {
    throw new Error("token exchange failed");
  }
  const json = (await res.json()) as { access_token?: string };
  if (!json.access_token) {
    throw new Error("token missing");
  }
  setMemoryToken(json.access_token);
  spentCodes.add(code);
  return true;
}

function base64url(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) {
    bin += String.fromCharCode(b);
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
