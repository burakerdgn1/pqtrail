// Test / example code context of an occurrence (docs/plan/F2.md, context section).
//
// The mark is written per occurrence, never per component: an asset's bom-ref does
// not depend on its context, so test and production uses of one algorithm share a
// component, and a component-level mark could hide a production use after a merge.
// `additionalContext` is a space separated token list: the API id first, then
// `pqtrail:context=test` for test code (read by internal/context on the Go side).

export const TEST_MARKER = 'pqtrail:context=test';

const TEST_DIRS = new Set(['test', 'tests', '__tests__', '__mocks__', 'e2e', 'fixtures', '__fixtures__', 'examples']);
const TEST_FILE = /\.(?:test|spec)\./;

/**
 * True for test or example code. `rel` is the '/'-separated path below the scan root;
 * never pass an absolute path, the repository may itself live under `.../test/`.
 * Matching is exact and case-sensitive: an unusual layout stays production code,
 * because a wrong mark would lower the criticality of a real use.
 */
export function isTestPath(rel: string): boolean {
  const segments = rel.split('/');
  const file = segments.pop()!;
  return TEST_FILE.test(file) || segments.some((s) => TEST_DIRS.has(s));
}

const TOKEN_BREAK = /[\s,;]/;

/** How many rejected API names a BOM lists individually. */
export const MAX_UNSAFE_API_WARNINGS = 50;

const MAX_UNSAFE_API_CHARS = 200;

/**
 * True when `api` cannot be stored as one additionalContext token.
 * Space, comma and semicolon are the separators the Go side splits on, and a
 * `pqtrail:` substring can forge the test-code marker. The call is not
 * recorded; the scanner reports the name and its location as a warning.
 */
export function isUnsafeAPIToken(api: string): boolean {
  return TOKEN_BREAK.test(api) || api.includes('pqtrail:');
}

/** A call dropped because its API name cannot be one additionalContext token. */
export interface UnsafeAPIWarning {
  location: string;
  line: number;
  column: number;
  api: string;
}

/** Printable, one line, bounded. Control characters become "?". */
export function displayAPI(api: string): string {
  return boundVisible(api, MAX_UNSAFE_API_CHARS);
}

function boundVisible(s: string, max: number): string {
  let out = '';
  for (const ch of s) {
    const c = ch.codePointAt(0)!;
    const piece = c < 0x20 || c === 0x7f ? '?' : ch;
    if (out.length + piece.length > max) return out + '…';
    out += piece;
  }
  return out;
}

/** `path \t line \t column \t api`, the CycloneDX property value. */
export function unsafeAPIValue(w: UnsafeAPIWarning): string {
  return `${boundVisible(w.location, 300)}\t${w.line}\t${w.column}\t${displayAPI(w.api)}`;
}

/** Sentence shared with the Go report and stderr, without a "warning:" prefix. */
export function unsafeAPIWarningText(w: UnsafeAPIWarning): string {
  const [location, line, column, api] = unsafeAPIValue(w).split('\t');
  return `rejected API name at ${location}:${line}:${column}: ${api}`;
}

/** `additionalContext` value: API id, plus the test marker for test code. */
export function occurrenceContext(api: string, rel: string): string {
  return isTestPath(rel) ? `${api} ${TEST_MARKER}` : api;
}
