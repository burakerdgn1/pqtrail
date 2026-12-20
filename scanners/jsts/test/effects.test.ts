// Soundness of the alias analysis where functions call each other: a write must be found
// whatever path leads to it. A missed write would give a guessed name.
import { describe, expect, it } from 'vitest';
import { scanSource } from './helpers.js';

const JWT = "const jwt = require('jsonwebtoken');";
const names = (lines: string[]): string[] => scanSource([JWT, ...lines, ''].join('\n')).map((s) => s.split(' ')[1]!);

describe('writes in recursive functions', () => {
  it.each<[string, string[]]>([
    ['second way into the cycle', [
      "const inner = { algorithm: 'RS256' };",
      'const outer = { inner };',
      'function f(p) { g(p); p.algorithm = x; }',
      'function g(p) { f(p); }',
      'f(outer);',
      'g(inner);',
      'jwt.sign(p, k, inner);',
    ]],
    ['recursion into a member', [
      "const inner = { algorithm: 'RS256' };",
      'const outer = { next: { next: inner } };',
      'function walk(p) { p.algorithm = x; walk(p.next); }',
      'walk(outer);',
      'jwt.sign(p, k, inner);',
    ]],
    ['mutual recursion into a member', [
      "const inner = { algorithm: 'RS256' };",
      'const outer = { next: inner };',
      'function a(p) { b(p); b(p.next); }',
      'function b(p) { if (p.next) a(p); else p.algorithm = x; }',
      'a(outer);',
      'jwt.sign(p, k, inner);',
    ]],
    ['a project method called log that writes', [
      "const opts = { algorithm: 'RS256' };",
      'const audit = { log(o) { o.algorithm = x; } };',
      'audit.log(opts);',
      'jwt.sign(p, k, opts);',
    ]],
  ])('%s', (_, lines) => expect(names(lines)).toEqual(['UNRESOLVED']));

  it('recursion that only reads keeps the constant', () => {
    expect(names([
      "const opts = { algorithm: 'RS256', next: null };",
      'function a(p) { b(p); return p.algorithm; }',
      'function b(p) { if (p.next) a(p.next); }',
      'a(opts);',
      'jwt.sign(p, k, opts);',
    ])).toEqual(['RSASSA-PKCS1-SHA-256']);
  });

  it('large recursive groups stay cheap', () => {
    const n = 300;
    const lines = ["const opts = { algorithm: 'RS256' };"];
    for (let i = 0; i < n; i++) lines.push(`function f${i}(p) { f${(i * 7 + 1) % n}(p); f${(i * 13 + 5) % n}(p.next); f${(i + 1) % n}({ next: p }); }`);
    lines.push('f0(opts);', 'jwt.sign(p, k, opts);');
    const t = performance.now();
    expect(names(lines)).toHaveLength(1);
    expect(performance.now() - t).toBeLessThan(5000);
  });
});
