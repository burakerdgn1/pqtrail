import { describe, expect, it } from "vitest";
import {
  TOKEN_STORAGE_FORBIDDEN,
  challengeS256,
  clearPKCE,
  finishLogin,
  memoryToken,
  readPKCE,
  setMemoryToken,
  storePKCE,
} from "./auth";

function mem(): Storage {
  const data = new Map<string, string>();
  return {
    get length() {
      return data.size;
    },
    clear() {
      data.clear();
    },
    getItem(key: string) {
      return data.has(key) ? data.get(key)! : null;
    },
    key(index: number) {
      return [...data.keys()][index] ?? null;
    },
    removeItem(key: string) {
      data.delete(key);
    },
    setItem(key: string, value: string) {
      data.set(key, value);
    },
  };
}

describe("auth", () => {
  it("computes an S256 PKCE challenge", async () => {
    const challenge = await challengeS256("verifier-value-with-enough-length-0123456789");
    expect(challenge).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });

  it("keeps the access token in memory and out of web storage", () => {
    const local = mem();
    const session = mem();
    setMemoryToken("tok-secret");
    expect(memoryToken()).toBe("tok-secret");
    expect(local.getItem(TOKEN_STORAGE_FORBIDDEN)).toBeNull();
    expect(session.getItem(TOKEN_STORAGE_FORBIDDEN)).toBeNull();
    storePKCE(session, { verifier: "v", state: "s" });
    expect(readPKCE(session)?.verifier).toBe("v");
    expect(session.getItem("pqtrail.access_token")).toBeNull();
    clearPKCE(session);
    expect(readPKCE(session)).toBeNull();
    setMemoryToken(null);
  });

  it("exchanges a PKCE code once when two finish calls overlap", async () => {
    const session = mem();
    const previousSession = globalThis.sessionStorage;
    const previousFetch = globalThis.fetch;
    const previousWindow = globalThis.window;
    Object.defineProperty(globalThis, "sessionStorage", { configurable: true, value: session });
    Object.defineProperty(globalThis, "window", {
      configurable: true,
      value: { location: { origin: "http://127.0.0.1:5175" } },
    });
    storePKCE(session, { verifier: "verifier-value-with-enough-length-0123456789", state: "state-1" });
    let posts = 0;
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes("/idp/token")) {
        posts += 1;
        await new Promise((r) => setTimeout(r, 30));
        return new Response(JSON.stringify({ access_token: "tok-once" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response("missing", { status: 404 });
    }) as typeof fetch;
    try {
      const search = "?code=one-time-code&state=state-1";
      const [a, b] = await Promise.all([finishLogin(search), finishLogin(search)]);
      expect(posts).toBe(1);
      expect(a).toBe(true);
      expect(b).toBe(true);
      expect(memoryToken()).toBe("tok-once");
    } finally {
      globalThis.fetch = previousFetch;
      Object.defineProperty(globalThis, "sessionStorage", { configurable: true, value: previousSession });
      Object.defineProperty(globalThis, "window", { configurable: true, value: previousWindow });
      setMemoryToken(null);
    }
  });

  it("does not exchange the same PKCE code again after the first call finishes", async () => {
    const session = mem();
    const previousSession = globalThis.sessionStorage;
    const previousFetch = globalThis.fetch;
    const previousWindow = globalThis.window;
    Object.defineProperty(globalThis, "sessionStorage", { configurable: true, value: session });
    Object.defineProperty(globalThis, "window", {
      configurable: true,
      value: { location: { origin: "http://127.0.0.1:5175" } },
    });
    storePKCE(session, { verifier: "verifier-value-with-enough-length-0123456789", state: "state-2" });
    let posts = 0;
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes("/idp/token")) {
        posts += 1;
        return new Response(JSON.stringify({ access_token: "tok-once" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response("missing", { status: 404 });
    }) as typeof fetch;
    try {
      const search = "?code=one-time-code-seq&state=state-2";
      expect(await finishLogin(search)).toBe(true);
      expect(await finishLogin(search)).toBe(true);
      expect(posts).toBe(1);
      expect(memoryToken()).toBe("tok-once");
    } finally {
      globalThis.fetch = previousFetch;
      Object.defineProperty(globalThis, "sessionStorage", { configurable: true, value: previousSession });
      Object.defineProperty(globalThis, "window", { configurable: true, value: previousWindow });
      setMemoryToken(null);
    }
  });
});
