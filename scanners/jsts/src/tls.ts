// TLS configuration in code (CONVENTIONS section 11.1): the option objects given to
// node's tls, https and http2 server and client calls.
//
// A setting is only reported when it is written in an object the analyzer can see. An
// object that comes from outside says nothing; a written setting whose value is not
// certain (not constant, changed later, or possibly replaced by a later unknown spread)
// is UNRESOLVED.

import ts from 'typescript';
import * as A from './algorithms.js';
import type { Asset } from './algorithms.js';
import { MAX_ARRAY_ITEMS, returnedExpressions, unwrap, type Analyzer, type Origin, type Val } from './analyzer.js';
import type { Args, Detection } from './apis.js';
import { opensslSuite } from './tls-suites.js';

/** The calls that take TLS options, and the argument positions that may hold them. */
const APIS: Record<string, number> = A.table({
  'node:tls.createServer': 1,
  'node:tls.connect': 3,
  'node:tls.createSecureContext': 1,
  'node:https.createServer': 1,
  'node:http2.createSecureServer': 1,
});

const VERSIONS = ['1.0', '1.1', '1.2', '1.3'];
const VERSION_NAMES: Record<string, string> = A.table({ TLSv1: '1.0', 'TLSv1.1': '1.1', 'TLSv1.2': '1.2', 'TLSv1.3': '1.3' });
const NO_VERSION: Record<string, string> = A.table({ SSL_OP_NO_TLSv1: '1.0', SSL_OP_NO_TLSv1_1: '1.1', SSL_OP_NO_TLSv1_2: '1.2', SSL_OP_NO_TLSv1_3: '1.3' });

const MAX_HOPS = 12;
/** Cipher lists are often longer than other constants. */
const MAX_LIST_TEXT = 8192;
const MAX_TOKENS = 256;

interface Hit {
  /** The expression that sets the value; undefined for a method or accessor. */
  expr: ts.Expression | undefined;
  /** Nothing that comes later can replace it. */
  certain: boolean;
}

/** What an expression used as (part of) the options contributes to one setting. */
interface Setting {
  hit?: Hit;
  /** Something unknown in it may define (or replace) the setting. */
  clobber: boolean;
}

const NOTHING: Setting = { clobber: false };
const OPAQUE: Setting = { clobber: true };

/** Where an options expression is read from. */
interface Scope {
  /** The TLS call, or the `return` expression of a function that builds the options. */
  site: ts.Node;
  /** Writes that are applied in order, so they are no unknown change. */
  applied: ReadonlySet<ts.Node>;
  /** The function whose result is read: what a caller does with it is judged there. */
  within: ts.FunctionLikeDeclaration | undefined;
  memo: Map<ts.Node, Setting>;
}

type Access = ts.PropertyAccessExpression | ts.ElementAccessExpression;

const inside = (n: ts.Node, outer: ts.Node): boolean => n.getSourceFile() === outer.getSourceFile() && n.pos >= outer.pos && n.end <= outer.end;

/** The enclosing function, or the file. */
function container(n: ts.Node): ts.Node {
  let p = n.parent;
  while (!ts.isSourceFile(p) && !ts.isFunctionLike(p)) p = p.parent;
  return p;
}

/** Looks up one key in an options expression; `memo` keeps shared spreads linear. */
class Lookup {
  private readonly active = new Set<ts.Node>();
  private work = 0;

  constructor(
    private readonly an: Analyzer,
    private readonly key: string,
  ) {}

  at(e: ts.Expression): Setting {
    return this.of(e, { site: this.an.site ?? e, applied: new Set(), within: undefined, memo: new Map() }, 0);
  }

  private of(e: ts.Expression, scope: Scope, depth: number): Setting {
    const done = scope.memo.get(e);
    if (done) return done;
    if (depth > MAX_HOPS || this.active.has(e) || ++this.work > 2000) return OPAQUE;
    this.active.add(e);
    const out = this.lookup(e, scope, depth);
    this.active.delete(e);
    scope.memo.set(e, out);
    return out;
  }

  private lookup(e: ts.Expression, scope: Scope, depth: number): Setting {
    let x = unwrap(e);
    while (ts.isAwaitExpression(x)) x = unwrap(x.expression);
    if (ts.isIdentifier(x)) {
      const bound = this.binding(x, scope, depth);
      if (bound) return bound;
    }
    if (ts.isCallExpression(x)) {
      const callee = unwrap(x.expression);
      if (ts.isPropertyAccessExpression(callee) && callee.name.text === 'assign' && this.an.isGlobal(unwrap(callee.expression), 'Object')) {
        const args = x.arguments;
        return this.changed([x], this.sequence(args.length, (i) => this.of(args[i]!, scope, depth + 1)), scope);
      }
      const f = this.an.evaluate(callee);
      if (f?.k === 'func') return this.returned(f.node, scope, depth);
    }
    const v = this.an.evaluate(x);
    if (v?.k === 'obj') return this.object(v, scope, depth);
    if (v) return v.k === 'undef' || v.k === 'null' || v.k === 'bool' ? NOTHING : OPAQUE;
    if (ts.isConditionalExpression(x)) return this.alternatives([x.whenTrue, x.whenFalse], scope, depth);
    if (ts.isBinaryExpression(x)) {
      const k = x.operatorToken.kind;
      if (k === ts.SyntaxKind.AmpersandAmpersandToken) return this.either([this.of(x.right, scope, depth + 1), NOTHING]);
      if (k === ts.SyntaxKind.BarBarToken || k === ts.SyntaxKind.QuestionQuestionToken) return this.alternatives([x.left, x.right], scope, depth);
    }
    return OPAQUE;
  }

  /**
   * A local variable or parameter: its initial value with the writes of the file applied in
   * order (CONVENTIONS section 12.1). undefined: not such a binding.
   */
  private binding(id: ts.Identifier, scope: Scope, depth: number): Setting | undefined {
    const { decl, sym } = this.an.declarationOf(id);
    if (!decl || !sym) return undefined;
    let init: ts.Expression | undefined;
    if (ts.isVariableDeclaration(decl) && ts.isIdentifier(decl.name)) {
      if (!decl.initializer || !this.an.isStableBinding(decl, sym)) return undefined;
      init = decl.initializer;
    } else if (!ts.isParameter(decl) || !ts.isIdentifier(decl.name) || this.an.isReassigned(sym)) return undefined;
    const writes = this.an.effects.writesOf(sym, decl, id.text);
    const inner: Scope = writes.length === 0 ? scope : { ...scope, applied: new Set([...scope.applied, ...writes]), memo: new Map() };
    let out = init ? this.changed([init], this.of(init, inner, depth + 1), inner) : OPAQUE;
    const elsewhere: Access[] = [];
    for (const w of writes) {
      const key = this.an.accessKey(w, true);
      if (key !== undefined && key !== this.key) continue;
      const order = this.order(w, decl, scope.site);
      if (order === 'later') continue;
      if (order === 'elsewhere') elsewhere.push(w);
      else out = this.write(out, w, key, order === 'certain', depth);
    }
    // Another function writes it: when that happens is not followed.
    for (const w of elsewhere) out = this.write(out, w, this.an.accessKey(w, true), false, depth);
    return out;
  }

  /** How a write stands to the place where the object is read. */
  private order(w: Access, decl: ts.Declaration, site: ts.Node): 'certain' | 'maybe' | 'later' | 'elsewhere' {
    const from = container(w);
    // The outermost function around the site that is nested in the writer's scope, else the site.
    let point: ts.Node = site;
    let scope = container(site);
    while (scope !== from && !ts.isSourceFile(scope)) {
      point = scope;
      scope = container(scope);
    }
    if (scope !== from || (point !== site && !ts.isSourceFile(from))) return 'elsewhere';
    for (let n: ts.Node = w.parent; n !== from; n = n.parent) {
      if (ts.isIterationStatement(n, false) && inside(point, n) && !inside(decl, n)) return 'maybe';
    }
    if (w.pos >= point.end) return point === site ? 'later' : 'maybe';
    let top: ts.Node = w;
    while (ts.isParenthesizedExpression(top.parent) || ts.isNonNullExpression(top.parent) || ts.isAsExpression(top.parent)) top = top.parent;
    const op = top.parent;
    if (ts.isBinaryExpression(op) || ts.isDeleteExpression(op)) top = op;
    const statement = top.parent;
    if (!ts.isExpressionStatement(statement)) return 'maybe';
    const block = statement.parent;
    if (!(ts.isBlock(block) || ts.isSourceFile(block)) || !inside(point, block)) return 'maybe';
    const holds = inside(decl, block) || (ts.isParameter(decl) && decl.parent === block.parent);
    return holds ? 'certain' : 'maybe';
  }

  private write(before: Setting, w: Access, key: string | undefined, certain: boolean, depth: number): Setting {
    // o[name] = v may replace any setting written so far; it names none that was not.
    if (key === undefined) return before.hit ? { hit: { expr: before.hit.expr, certain: false }, clobber: before.clobber } : before;
    let top: ts.Node = w;
    while (ts.isParenthesizedExpression(top.parent) || ts.isNonNullExpression(top.parent) || ts.isAsExpression(top.parent)) top = top.parent;
    const op = top.parent;
    if (ts.isDeleteExpression(op) && certain) return NOTHING;
    const assigned = ts.isBinaryExpression(op) && op.operatorToken.kind === ts.SyntaxKind.EqualsToken ? op.right : undefined;
    if (assigned && certain && depth <= MAX_HOPS) return { hit: { expr: assigned, certain: true }, clobber: false };
    return { hit: { expr: assigned, certain: false }, clobber: before.clobber };
  }

  /** The object a project function builds: every `return` is read (CONVENTIONS section 12.2). */
  private returned(fn: ts.FunctionLikeDeclaration, scope: Scope, depth: number): Setting {
    if (fn.asteriskToken || !fn.body || this.active.has(fn)) return OPAQUE;
    const exprs = returnedExpressions(fn.body);
    if (!exprs || exprs.length === 0 || exprs.length > MAX_TOKENS) return OPAQUE;
    this.active.add(fn);
    const all = exprs.map((r) => this.of(r, { site: r, applied: scope.applied, within: fn, memo: new Map() }, depth + 1));
    this.active.delete(fn);
    return this.either(all);
  }

  private alternatives(branches: readonly ts.Expression[], scope: Scope, depth: number): Setting {
    return this.either(branches.map((b) => this.of(b, scope, depth + 1)));
  }

  /** One of several objects is used: a setting is known only if all write the same constant. */
  private either(all: readonly Setting[]): Setting {
    const hit = all.find((r) => r.hit)?.hit;
    const clobber = all.some((r) => r.clobber);
    if (!hit) return { clobber };
    const text = hit.expr && longText(this.an, hit.expr);
    const same = text !== undefined && all.every((r) => r.hit?.certain && !r.clobber && r.hit.expr && longText(this.an, r.hit.expr) === text);
    return { hit: { expr: hit.expr, certain: same }, clobber };
  }

  /** Sources applied in order: the last one that writes the key wins. */
  private sequence(count: number, at: (i: number) => Setting): Setting {
    let clobber = false;
    for (let i = count - 1; i >= 0; i--) {
      const r = at(i);
      if (r.hit) return { hit: { expr: r.hit.expr, certain: r.hit.certain && !clobber }, clobber: clobber || r.clobber };
      clobber ||= r.clobber;
    }
    return { clobber };
  }

  private changed(made: readonly ts.Expression[], s: Setting, scope: Scope): Setting {
    if (!s.hit) return s;
    const changed = made.some((m) => {
      const fn = scope.within && inside(m, scope.within) ? scope.within : undefined;
      // Inside a builder only what the builder itself does counts; returning is no change.
      const skip = (n: ts.Node): boolean =>
        scope.applied.has(n) || (fn !== undefined && (!inside(n, fn) || ts.isReturnStatement(n.parent) || n === fn.body));
      return this.an.effects.mayChange(m, this.key, skip);
    });
    return changed ? { hit: { expr: s.hit.expr, certain: false }, clobber: s.clobber } : s;
  }

  private object(v: Extract<Val, { k: 'obj' }>, scope: Scope, depth: number): Setting {
    if (v.omit?.has(this.key)) return NOTHING;
    const out = this.sequence(v.layers.length, (i) => this.literal(v.layers[i]!, scope, depth));
    return this.changed([...v.made, ...v.layers], out, scope);
  }

  private literal(node: ts.ObjectLiteralExpression, scope: Scope, depth: number): Setting {
    return this.sequence(node.properties.length, (i): Setting => {
      const p = node.properties[i]!;
      if (ts.isSpreadAssignment(p)) return this.of(p.expression, scope, depth + 1);
      let name: string | undefined;
      if (ts.isComputedPropertyName(p.name)) {
        const k = this.an.evaluate(p.name.expression);
        if (k?.k !== 'str' && k?.k !== 'num') return OPAQUE;
        name = String(k.v);
      } else name = ts.isIdentifier(p.name) || ts.isStringLiteralLike(p.name) ? p.name.text : undefined;
      if (name !== this.key) return NOTHING;
      const expr = ts.isPropertyAssignment(p) ? p.initializer : ts.isShorthandPropertyAssignment(p) ? p.name : undefined;
      return { hit: { expr, certain: true }, clobber: false };
    });
  }
}

/** A constant string, also a long list built with join, + or a template. */
function longText(an: Analyzer, e: ts.Expression, depth = 0): string | undefined {
  const v = an.evaluate(e);
  if (v) return v.k === 'str' && v.v.length <= MAX_LIST_TEXT ? v.v : undefined;
  if (depth > MAX_HOPS) return undefined;
  const x = unwrap(e);
  const part = (y: ts.Expression): string | undefined => longText(an, y, depth + 1);
  let out: string | undefined;
  if (ts.isBinaryExpression(x) && x.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    const l = part(x.left);
    const r = l === undefined ? undefined : part(x.right);
    out = r === undefined ? undefined : l! + r;
  } else if (ts.isTemplateExpression(x)) {
    out = x.head.text;
    for (const span of x.templateSpans) {
      const s = part(span.expression);
      if (s === undefined || out.length + s.length > MAX_LIST_TEXT) return undefined;
      out += s + span.literal.text;
    }
  } else if (ts.isCallExpression(x) && ts.isPropertyAccessExpression(x.expression) && x.expression.name.text === 'join') {
    const items = an.items(an.evaluate(x.expression.expression));
    const sep = x.arguments.length === 0 ? ',' : an.str(x.arguments[0]);
    if (!items || sep === undefined || items.length > MAX_ARRAY_ITEMS) return undefined;
    const parts: string[] = [];
    let size = 0;
    for (const item of items) {
      const s = item && part(item);
      if (s === undefined || (size += s.length + sep.length) > MAX_LIST_TEXT) return undefined;
      parts.push(s);
    }
    out = parts.join(sep);
  } else if (ts.isIdentifier(x)) {
    const { decl, sym } = an.declarationOf(x);
    if (decl && ts.isVariableDeclaration(decl) && decl.initializer && an.isStableBinding(decl, sym)) return part(decl.initializer);
  }
  return out !== undefined && out.length <= MAX_LIST_TEXT ? out : undefined;
}

/** A written setting: its constant text, null if it is not certain, undefined if not set. */
function textSetting(an: Analyzer, options: ts.Expression, key: string): string | null | undefined {
  const { hit } = new Lookup(an, key).at(options);
  if (!hit) return undefined;
  if (!hit.certain || !hit.expr) return null;
  const v = an.evaluate(hit.expr);
  if (v?.k === 'undef' || v?.k === 'null') return undefined;
  return longText(an, hit.expr) ?? null;
}

/** Names of the crypto.constants flags that are certainly set in `e`. */
function constantFlags(an: Analyzer, e: ts.Expression, out: Set<string>, depth = 0): void {
  if (depth > MAX_HOPS) return;
  const x = unwrap(e);
  if (ts.isBinaryExpression(x) && x.operatorToken.kind === ts.SyntaxKind.BarToken) {
    constantFlags(an, x.left, out, depth + 1);
    constantFlags(an, x.right, out, depth + 1);
    return;
  }
  if (ts.isIdentifier(x)) {
    const { decl, sym } = an.declarationOf(x);
    if (decl && ts.isVariableDeclaration(decl) && ts.isIdentifier(decl.name)) {
      // Follow the initializer: evaluate() would read `c ? constants.X : 0` as the constant.
      if (decl.initializer && an.isStableBinding(decl, sym)) constantFlags(an, decl.initializer, out, depth + 1);
      return;
    }
  }
  if (!ts.isIdentifier(x) && !ts.isPropertyAccessExpression(x) && !ts.isElementAccessExpression(x)) return;
  const v = an.evaluate(x);
  if (v?.k === 'org' && v.o.path.at(-2) === 'constants') out.add(v.o.path.at(-1)!);
}

function versions(an: Analyzer, options: ts.Expression): Asset[] {
  let unknown = false;
  const bounds: (string | undefined)[] = ['minVersion', 'maxVersion'].map((key) => {
    const s = textSetting(an, options, key);
    if (s === undefined) return undefined;
    const version = s === null ? undefined : VERSION_NAMES[s];
    if (version === undefined) unknown = true;
    return version;
  });
  const [min, max] = bounds;
  // Both bounds: every version between them. One: only that one, the other end is a runtime default.
  let set = bounds.filter((b) => b !== undefined);
  if (min !== undefined && max !== undefined && min <= max) set = VERSIONS.filter((v) => v >= min && v <= max);
  if (set.length > 0) {
    const { hit } = new Lookup(an, 'secureOptions').at(options);
    if (hit?.certain && hit.expr) {
      const flags = new Set<string>();
      constantFlags(an, hit.expr, flags);
      const off = new Set([...flags].map((f) => NO_VERSION[f]));
      set = set.filter((v) => !off.has(v));
    }
  }
  const out = [...new Set(set)].map(A.tlsVersionAsset);
  if (unknown) out.push(A.unresolvedProtocol());
  return out;
}

/** Suites named one by one in an OpenSSL cipher list; group words are not expanded. */
export function suitesOf(list: string): string[] {
  const out = new Set<string>();
  const banned = new Set<string>();
  for (const token of list.split(/[:, ]+/).slice(0, MAX_TOKENS)) {
    if (token === '' || token.startsWith('@') || token.startsWith('+')) continue;
    if (token.startsWith('!') || token.startsWith('-')) {
      const suite = opensslSuite(token.slice(1));
      if (suite === undefined) continue;
      // A suite that is named and then removed is not offered; "!" also bans it for good.
      out.delete(suite);
      if (token.startsWith('!')) banned.add(suite);
      continue;
    }
    const suite = opensslSuite(token);
    if (suite !== undefined) out.add(suite);
  }
  return [...out].filter((s) => !banned.has(s)).sort();
}

function ciphers(an: Analyzer, options: ts.Expression): Asset[] {
  const s = textSetting(an, options, 'ciphers');
  if (s === undefined) return [];
  if (s === null) return [A.unresolvedProtocol()];
  const suites = suitesOf(s);
  return suites.length > 0 ? [A.tlsSuitesAsset(suites)] : [];
}

/** Each part of a ':' separated list is one algorithm. */
function listAssets(an: Analyzer, options: ts.Expression, key: string, primitive: string, build: (part: string) => Asset | undefined): Asset[] {
  const s = textSetting(an, options, key);
  if (s === undefined) return [];
  if (s === null) return [A.unresolved(primitive)];
  return s
    .split(':')
    .slice(0, MAX_TOKENS)
    .map((part) => part.trim().replace(/^[?*]+/, ''))
    .filter((part) => part !== '')
    .flatMap((part) => build(part) ?? []);
}

function settings(an: Analyzer, options: ts.Expression): Asset[] {
  return [
    ...versions(an, options),
    ...ciphers(an, options),
    ...listAssets(an, options, 'ecdhCurve', 'key-agree', A.tlsGroupAsset),
    ...listAssets(an, options, 'sigalgs', 'signature', A.tlsSigalgAsset),
  ];
}

export function detectTls(an: Analyzer, origin: Origin, args: Args): Detection | undefined {
  if (origin.path.length !== 1) return undefined;
  const api = `${origin.mod}.${origin.path[0]}`;
  const positions = APIS[api];
  if (positions === undefined) return undefined;
  // connect(options) | connect(port, options) | connect(port, host, options)
  for (const arg of args.slice(0, positions)) {
    const assets = settings(an, arg);
    if (assets.length === 0) continue;
    // One asset is counted once per call.
    const unique = new Map(assets.map((a) => [JSON.stringify([a.name, a.props, a.protocol, a.resolution]), a]));
    return { api, assets: [...unique.values()] };
  }
  return undefined;
}
