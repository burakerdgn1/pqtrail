// What may happen to an object after it was created (CONVENTIONS section 7).
//
// Starting at the expression that creates an object, its uses are followed forward:
// through bindings, aliases, containers, exports and parameters of project functions.
// An effect is a write to a property (`o.a.b = x`, `o.list.push(x)`) or an escape: the
// object is handed to code that is not part of the project and may change it.
// Returning an object, reading it, copying it (`{ ...o }`), logging it and passing it to a
// tracked crypto library or to a side-effect free builtin are not effects.

import ts from 'typescript';
import { thisContainer, unwrap, type Analyzer } from './analyzer.js';
import { cjsExportTarget } from './modules.js';

export interface Effect {
  /** Property path from the object; '*' stands for any key. */
  path: readonly string[];
  /** true: anything below `path` may change; false: exactly the property `path` is written. */
  deep: boolean;
  node: ts.Node;
}

const MUTATING_METHODS = new Set(['push', 'pop', 'shift', 'unshift', 'splice', 'sort', 'reverse', 'fill', 'copyWithin', 'set', 'delete', 'clear', 'add']);
const READONLY_GLOBALS = new Set(['console', 'JSON', 'Array', 'String', 'Number', 'Boolean', 'Symbol', 'structuredClone', 'expect', 'Math']);
/** `logger.info(cfg)`: logging does not change its arguments, whatever the logger is. */
const LOG_METHODS = new Set(['log', 'trace', 'debug', 'info', 'warn', 'error']);
const OBJECT_WRITERS = new Set(['assign', 'defineProperty', 'defineProperties', 'setPrototypeOf', 'set', 'deleteProperty']);
const OBJECT_IDENTITY = new Set(['freeze', 'seal', 'preventExtensions']);
const LOGGER_PACKAGES = new Set(['pino', 'winston', 'bunyan', 'log4js', 'loglevel', 'debug', 'signale', 'consola', 'tslog', 'npmlog']);
/** Methods that hand out (or hand to a callback) what a container holds. */
const CONTAINER_METHODS = new Set([
  'forEach', 'map', 'filter', 'find', 'findLast', 'findIndex', 'findLastIndex', 'some', 'every', 'reduce', 'reduceRight', 'flat', 'flatMap',
  'slice', 'concat', 'at', 'get', 'values', 'entries', 'pop', 'shift', 'splice', 'sort', 'reverse', 'toSorted', 'toReversed', 'toSpliced', 'with',
]);
/** Path step for "the result of calling it". */
const CALL = '()';

const MAX_FOLLOW_DEPTH = 60;
/** Uses followed in one scan; beyond it every object counts as changed. */
const MAX_TOTAL_USES = 5_000_000;
/** More effects than this on one object are summarised as "anything may change". */
/** Repetitions of a recursive group, and the length of a followed property path. */
const MAX_ROUNDS = 8;
const MAX_PATH = 8;
const MAX_EFFECTS = 100;

const NONE: readonly Effect[] = [];
const anything = (node: ts.Node): Effect => ({ path: [], deep: true, node });
/** Answer when a limit is reached: the object counts as changed for every call site. */
const unknownUses = (node: ts.Node): Effect[] => [anything(node.getSourceFile()), { path: ['*'], deep: false, node }];
/** Without repetitions: the same write is often reached on several ways. */
function distinct(all: readonly Effect[]): readonly Effect[] {
  // A longer path is cut to "anything below its start".
  const list = all.some((e) => e.path.length > MAX_PATH) ? all.map((e) => (e.path.length > MAX_PATH ? { path: e.path.slice(0, MAX_PATH), deep: true, node: e.node } : e)) : all;
  if (list.length < 2) return list;
  const seen = new Map<ts.Node, Set<string>>();
  return list.filter((e) => {
    const id = `${e.deep}\0${e.path.join('\0')}`;
    const ids = seen.get(e.node);
    if (ids?.has(id)) return false;
    if (ids) ids.add(id);
    else seen.set(e.node, new Set([id]));
    return true;
  });
}
const isUnknown = (e: Effect): boolean => e.deep && e.path.length === 0 && ts.isSourceFile(e.node);

const matches = (a: string, b: string): boolean => a === b || a === '*' || b === '*';

/** Effects on `container[key]`, seen from the object stored there. */
function slice(effects: readonly Effect[], key: string): readonly Effect[] {
  const out: Effect[] = [];
  for (const e of effects) {
    if (e.path.length === 0) out.push(e);
    else if (matches(e.path[0]!, key) && (e.deep || e.path.length > 1)) out.push({ ...e, path: e.path.slice(1) });
  }
  return out;
}

/** Effects on an object read from `o[key]`, seen from `o`. */
function prefix(effects: readonly Effect[], key: string): readonly Effect[] {
  return effects.map((e) => ({ ...e, path: [key, ...e.path] }));
}

interface FileIndex {
  /** Identifier nodes by text, split by symbol on first use. */
  names: Map<string, ts.Identifier[]>;
  bySymbol: Map<string, Map<ts.Symbol, ts.Identifier[]>>;
  /** Property accesses by name. */
  members: Map<string, ts.Expression[]>;
  /** Per class or object literal: `this` nodes that are written through or handed on. */
  thisNodes: Map<ts.Node, ts.Expression[]>;
  /** Per object literal: `this.<name>` accesses by name. */
  thisMembers: Map<ts.Node, Map<string, ts.Expression[]>>;
}

export class Effects {
  private readonly files = new Map<ts.SourceFile, FileIndex>();
  private readonly cache = new Map<unknown, readonly Effect[]>();
  private readonly thisCache = new Map<ts.Node, readonly Effect[]>();
  private readonly requires = new Map<ts.SourceFile, ts.CallExpression[]>();
  /** Keys being collected, with their position on the stack. */
  private readonly active = new Map<unknown, number>();
  /** Per active key: the lowest stack position its result depends on. */
  private readonly lows: number[] = [];
  /**
   * Members of a group of mutually recursive functions: their result so far, and the stack
   * position of the group's first member. The first member repeats the collection until no
   * result grows; only then are results complete, and these entries are dropped.
   */
  private readonly partial = new Map<unknown, { out: readonly Effect[]; low: number }>();
  private readonly soFar = new Map<unknown, readonly Effect[]>();
  private grown = false;
  /** The part of `an.cutoffs` that is due to such groups. */
  private cycleCuts = 0;
  private depth = 0;
  private uses = 0;

  constructor(private readonly an: Analyzer) {}

  /** Registers a `require('./file')` call of the project. */
  addRequire(target: ts.SourceFile, call: ts.CallExpression): void {
    const list = this.requires.get(target);
    if (list) list.push(call);
    else this.requires.set(target, [call]);
  }

  // ---- queries ----------------------------------------------------------------------------

  /** The accesses through which the file of `decl` writes, or deletes, a property of `sym`. */
  writesOf(sym: ts.Symbol, decl: ts.Declaration, name: string): (ts.PropertyAccessExpression | ts.ElementAccessExpression)[] {
    const out: (ts.PropertyAccessExpression | ts.ElementAccessExpression)[] = [];
    for (const id of this.occurrences(decl.getSourceFile(), name, sym)) {
      let n: ts.Node = id;
      while (ts.isParenthesizedExpression(n.parent) || ts.isNonNullExpression(n.parent) || ts.isAsExpression(n.parent)) n = n.parent;
      const p = n.parent;
      if (!(ts.isPropertyAccessExpression(p) || ts.isElementAccessExpression(p)) || p.expression !== n) continue;
      let access: ts.Node = p;
      while (ts.isParenthesizedExpression(access.parent) || ts.isNonNullExpression(access.parent) || ts.isAsExpression(access.parent)) access = access.parent;
      if (isWriteTarget(access)) out.push(p);
    }
    return out.sort((a, b) => a.pos - b.pos);
  }

  /**
   * May property `key` (undefined = any) of the object created by `made` differ from its
   * definition? Effects for which `skip` holds are accounted for by the caller.
   */
  mayChange(made: ts.Expression, key: string | undefined, skip?: (node: ts.Node) => boolean): boolean {
    let all: readonly Effect[] = this.contextOf(made);
    if (ts.isObjectLiteralExpression(made)) {
      const own = this.thisWrites(made);
      if (own.length > 0) all = [...all, ...own];
    }
    for (const e of all) {
      if (skip?.(e.node)) continue;
      if (e.deep) {
        if (e.path.length === 0 && !this.happensLater(e.node, made)) return true;
      } else if (e.path.length === 1 && (key === undefined || matches(e.path[0]!, key))) return true;
    }
    return false;
  }

  /** May the object returned by `made` be changed in place (a write, a mutating call, an escape)? */
  mayBeModified(made: ts.Expression): boolean {
    return this.contextOf(made).some((e) => {
      if (!e.deep) return true;
      const callee = ts.isCallExpression(e.node) ? e.node.expression : undefined;
      if (callee && ts.isPropertyAccessExpression(callee) && (callee.name.text === 'concat' || callee.name.text === 'clamp')) return true;
      return e.path.length === 0 && !this.happensLater(e.node, made);
    });
  }

  /** May an importer of `sf` change the export `name`? */
  exportMayChange(sf: ts.SourceFile, name: string): boolean {
    return this.exportUses(sf, undefined).some((e) =>
      e.deep ? e.path.length === 0 && !ts.isSourceFile(e.node) : e.path.length === 1 && matches(e.path[0]!, name),
    );
  }

  /** Writes to `this[key]` inside a class. */
  writesToThis(c: ts.ClassLikeDeclaration, key: string): readonly Effect[] {
    return this.thisWrites(c).filter((e) => e.path.length === 1 && matches(e.path[0]!, key));
  }

  /**
   * An object that is handed on only after the analyzed call, in the same function and
   * not in a loop around both, was still intact at the call.
   */
  private happensLater(node: ts.Node, made: ts.Node): boolean {
    const site = this.an.site;
    if (!site) return false;
    this.an.cutoffs++; // the answer depends on the call site: never cache it
    if (node.getSourceFile() !== site.getSourceFile() || node.end <= site.end) return false;
    let n = node.parent;
    while (n) {
      if (ts.isFunctionLike(n) || ts.isSourceFile(n) || ts.isClassStaticBlockDeclaration(n) || ts.isPropertyDeclaration(n)) break;
      if (ts.isIterationStatement(n, false) && n.pos <= site.pos && site.end <= n.end) return false;
      n = n.parent;
    }
    let s = site.parent;
    while (s && !(ts.isFunctionLike(s) || ts.isSourceFile(s) || ts.isClassStaticBlockDeclaration(s) || ts.isPropertyDeclaration(s))) s = s.parent;
    if (n !== s || !s) return false;
    // An object that outlives the call of the function is seen changed by the next call.
    return ts.isSourceFile(s) || (made.getSourceFile() === s.getSourceFile() && made.pos >= s.pos && made.end <= s.end);
  }

  // ---- following uses ------------------------------------------------------------------------

  private dependsOn(low: number): void {
    const top = this.lows.length - 1;
    if (top >= 0 && low < this.lows[top]!) this.lows[top] = low;
    this.cycleCuts++;
    this.an.cutoffs++;
  }

  /** Runs `f` once per key, recursive groups until nothing is added; incomplete answers are not cached. */
  private memo(key: unknown, node: ts.Node, f: () => readonly Effect[]): readonly Effect[] {
    const hit = this.cache.get(key);
    if (hit) return hit;
    const part = this.partial.get(key);
    if (part) {
      // Incomplete for another reason than recursion (it depends on the call site): stays so.
      if (part.low === Infinity) this.an.cutoffs++;
      else this.dependsOn(part.low);
      return part.out;
    }
    const at = this.active.get(key);
    if (at !== undefined) {
      this.dependsOn(at);
      return this.soFar.get(key) ?? NONE;
    }
    if (this.depth > MAX_FOLLOW_DEPTH || ++this.uses > MAX_TOTAL_USES) {
      this.an.cutoffs++;
      return unknownUses(node);
    }
    const self = this.lows.length;
    const outerGrown = this.grown;
    this.active.set(key, self);
    this.lows.push(Infinity);
    this.depth++;
    try {
      for (let round = 1; ; round++) {
        const before = this.an.cutoffs;
        const cyclesBefore = this.cycleCuts;
        this.lows[self] = Infinity;
        if (!this.soFar.has(key)) this.grown = false;
        let out: readonly Effect[] = distinct(f());
        // "Unknown" already covers whatever a limit or a cycle left out, so it may be cached.
        if (out.length > MAX_EFFECTS || out.some(isUnknown)) {
          this.cache.set(key, (out = unknownUses(node)));
          this.soFar.delete(key);
          this.grown ||= outerGrown;
          return out;
        }
        const low = this.lows[self]!;
        const known = this.soFar.get(key);
        const grew = out.length > (known?.length ?? 0);
        if (low < self) {
          // Part of a group that started further up: that one decides when it is complete.
          this.soFar.set(key, out);
          this.partial.set(key, { out, low });
          this.grown = this.grown || grew || outerGrown;
          if (this.lows[self - 1]! > low) this.lows[self - 1] = low;
          return out;
        }
        if (low === self) {
          this.dropPartial(self);
          if (grew || this.grown) {
            this.soFar.set(key, out);
            this.grown = false;
            if (round < MAX_ROUNDS) continue;
            // Still growing (`f({ next: p })` in `f`): unknown, which covers everything.
            this.cache.set(key, (out = unknownUses(node)));
            this.soFar.delete(key);
            this.grown = true;
            return out;
          }
        }
        // Complete as far as recursion is concerned.
        const cuts = this.cycleCuts - cyclesBefore;
        this.cycleCuts -= cuts;
        this.an.cutoffs -= cuts;
        if (this.an.cutoffs === before) this.cache.set(key, out);
        else this.partial.set(key, { out, low: Infinity });
        this.soFar.delete(key);
        this.grown = outerGrown;
        return out;
      }
    } finally {
      this.active.delete(key);
      this.lows.length = self;
      if (--this.depth === 0) {
        this.partial.clear();
        this.soFar.clear();
        this.grown = false;
      }
    }
  }

  /** Forgets the results of the group that starts at stack position `low`. */
  private dropPartial(low: number): void {
    for (const [k, v] of this.partial) if (v.low !== Infinity && v.low >= low) this.partial.delete(k);
  }

  /** Effects on the value of expression `x`, caused by the place where `x` stands. */
  private contextOf(x: ts.Expression): readonly Effect[] {
    return this.memo(x, x, () => this.follow(x));
  }

  private follow(x: ts.Expression): readonly Effect[] {
    let n: ts.Node = x;
    let p = n.parent;
    while (
      ts.isParenthesizedExpression(p) ||
      ts.isAsExpression(p) ||
      ts.isNonNullExpression(p) ||
      ts.isSatisfiesExpression(p) ||
      ts.isTypeAssertionExpression(p) ||
      ts.isAwaitExpression(p)
    ) {
      n = p;
      p = p.parent;
    }
    if ((ts.isPropertyAccessExpression(p) || ts.isElementAccessExpression(p)) && p.expression === n) return this.memberUse(p);
    if (ts.isCallExpression(p) || ts.isNewExpression(p)) {
      if (p.expression !== n) return this.argumentUse(p, p.arguments!.indexOf(n as ts.Expression));
      return ts.isCallExpression(p) ? prefix(this.contextOf(p), CALL) : NONE;
    }
    if (ts.isVariableDeclaration(p) || ts.isParameter(p) || ts.isBindingElement(p)) return p.initializer === n ? this.bindingUse(p.name) : NONE;
    if (ts.isBinaryExpression(p)) {
      switch (p.operatorToken.kind) {
        case ts.SyntaxKind.EqualsToken:
        case ts.SyntaxKind.BarBarEqualsToken:
        case ts.SyntaxKind.QuestionQuestionEqualsToken:
        case ts.SyntaxKind.AmpersandAmpersandEqualsToken:
          return p.right === n ? [...this.assignedTo(p.left), ...this.contextOf(p)] : NONE;
        case ts.SyntaxKind.CommaToken:
          return p.right === n ? this.contextOf(p) : NONE;
        case ts.SyntaxKind.BarBarToken:
        case ts.SyntaxKind.QuestionQuestionToken:
        case ts.SyntaxKind.AmpersandAmpersandToken:
          return this.contextOf(p);
      }
      return NONE;
    }
    if (ts.isConditionalExpression(p)) return p.condition === n ? NONE : this.contextOf(p);
    if (ts.isPropertyAssignment(p)) return p.initializer === n ? this.storedIn(p.parent, p.name) : NONE;
    if (ts.isShorthandPropertyAssignment(p)) return this.storedIn(p.parent, p.name);
    if (ts.isSpreadAssignment(p)) return this.contextOf(p.parent).filter((e) => e.path.length > (e.deep ? 0 : 1)); // shallow copy
    if (ts.isArrayLiteralExpression(p)) return slice(this.contextOf(p), '*');
    if (ts.isSpreadElement(p)) return this.spreadUse(p);
    if (ts.isReturnStatement(p) || (ts.isArrowFunction(p) && p.body === n)) return this.returnUses(n);
    if (ts.isPropertyDeclaration(p)) {
      const name = p.name;
      if (p.initializer !== n) return NONE;
      return ts.isIdentifier(name) || ts.isPrivateIdentifier(name) || ts.isStringLiteral(name) ? this.fieldUses(p.getSourceFile(), name.text) : [anything(p)];
    }
    if (ts.isExportAssignment(p)) return this.exportUses(p.getSourceFile(), p.isExportEquals ? undefined : 'default');
    if (ts.isExportSpecifier(p)) return p.parent.parent.moduleSpecifier ? NONE : this.exportUses(p.getSourceFile(), p.name.text);
    if (ts.isForOfStatement(p) && p.expression === n && ts.isVariableDeclarationList(p.initializer)) {
      const d = p.initializer.declarations[0];
      return d ? prefix(this.bindingUse(d.name), '*') : NONE;
    }
    // Everything not known to be harmless may change the object.
    return isHarmless(n, p) ? NONE : [anything(p)];
  }

  /** `[...x]` shares the elements of x; `f(...x)` hands them to f. */
  private spreadUse(p: ts.SpreadElement): readonly Effect[] {
    const holder = p.parent;
    if (ts.isArrayLiteralExpression(holder)) {
      if (isWriteTarget(holder)) return NONE;
      return this.contextOf(holder).flatMap((e) => (e.deep ? [{ path: ['*'], deep: true, node: e.node }] : e.path.length > 1 ? [e] : []));
    }
    if (!ts.isCallExpression(holder) && !ts.isNewExpression(holder)) return [anything(p)];
    const callee = unwrap(holder.expression);
    const base = ts.isPropertyAccessExpression(callee) ? unwrap(callee.expression) : callee;
    if (ts.isIdentifier(base) && READONLY_GLOBALS.has(base.text) && !this.an.declarationOf(base).decl) return NONE;
    return this.an.evaluateShared(holder.expression)?.k === 'org' ? NONE : [{ path: ['*'], deep: true, node: holder }];
  }

  /** A returned object is what the calls of the function evaluate to. */
  private returnUses(n: ts.Node): readonly Effect[] {
    let f: ts.Node | undefined = n.parent;
    while (f && !ts.isFunctionLike(f)) f = f.parent;
    if (!f) return [anything(n)];
    const flags = ts.getCombinedModifierFlags(f as ts.Declaration);
    if (flags & ts.ModifierFlags.Async || (f as ts.FunctionDeclaration).asteriskToken) return [anything(n)];
    let uses: readonly Effect[];
    if (ts.isFunctionDeclaration(f)) {
      uses = f.name ? this.bindingUse(f.name) : NONE;
      if (flags & ts.ModifierFlags.Default) uses = [...uses, ...this.exportUses(f.getSourceFile(), 'default')];
    } else if (ts.isArrowFunction(f) || ts.isFunctionExpression(f)) uses = this.contextOf(f);
    else if (ts.isMethodDeclaration(f) && ts.isObjectLiteralExpression(f.parent)) uses = this.storedIn(f.parent, f.name);
    else if (ts.isMethodDeclaration(f) && ts.isIdentifier(f.name)) uses = this.fieldUses(f.getSourceFile(), f.name.text);
    else return [anything(n)];
    return slice(uses, CALL);
  }

  private memberUse(p: ts.PropertyAccessExpression | ts.ElementAccessExpression): readonly Effect[] {
    const key = this.an.accessKey(p, true) ?? '*';
    let n: ts.Node = p;
    while (ts.isParenthesizedExpression(n.parent) || ts.isNonNullExpression(n.parent) || ts.isAsExpression(n.parent)) n = n.parent;
    const g = n.parent;
    if (ts.isCallExpression(g) && g.expression === n) {
      const out: Effect[] = MUTATING_METHODS.has(key) ? [{ path: ['*'], deep: false, node: g }] : [];
      if (CONTAINER_METHODS.has(key)) out.push({ path: ['*'], deep: true, node: g });
      return [...out, ...prefix(prefix(this.contextOf(g), CALL), key)];
    }
    const write: Effect[] = isWriteTarget(n) ? [{ path: [key], deep: false, node: p }] : [];
    return [...write, ...prefix(this.contextOf(p), key)];
  }

  private storedIn(literal: ts.ObjectLiteralExpression, name: ts.PropertyName): readonly Effect[] {
    if (isWriteTarget(literal)) return NONE;
    const key = ts.isIdentifier(name) || ts.isStringLiteral(name) || ts.isNumericLiteral(name) ? name.text : '*';
    const out = [...slice(this.contextOf(literal), key)];
    const own = this.fileIndex(literal.getSourceFile()).thisMembers.get(literal);
    if (own) for (const [k, uses] of own) if (matches(k, key)) for (const u of uses) out.push(...this.contextOf(u));
    return out;
  }

  private assignedTo(target: ts.Expression): readonly Effect[] {
    const t = unwrap(target);
    if (ts.isIdentifier(t)) {
      if (t.text === 'exports') return this.exportUses(t.getSourceFile(), undefined);
      const { sym } = this.an.declarationOf(t);
      return sym ? this.symbolUses(sym, t.text) : [anything(t)];
    }
    const exported = cjsExportTarget(t);
    if (exported) return this.exportUses(t.getSourceFile(), exported.name);
    if (ts.isPropertyAccessExpression(t) && t.expression.kind === ts.SyntaxKind.ThisKeyword) return this.fieldUses(t.getSourceFile(), t.name.text);
    return [anything(t)];
  }

  private bindingUse(name: ts.BindingName): readonly Effect[] {
    if (ts.isIdentifier(name)) {
      const { sym } = this.an.declarationOf(name);
      return sym ? this.symbolUses(sym, name.text) : [anything(name)];
    }
    const out: Effect[] = [];
    for (const el of name.elements) {
      if (!ts.isBindingElement(el) || el.dotDotDotToken) continue;
      const key = el.propertyName ?? el.name;
      const k = ts.isObjectBindingPattern(name) && (ts.isIdentifier(key) || ts.isStringLiteral(key)) ? key.text : '*';
      out.push(...prefix(this.bindingUse(el.name), k));
    }
    return out;
  }

  private argumentUse(call: ts.CallExpression | ts.NewExpression, index: number): readonly Effect[] {
    const args = call.arguments!;
    const escaped = [anything(call)];
    if (index < 0 || args.slice(0, index).some(ts.isSpreadElement)) return escaped;
    const callee = unwrap(call.expression);
    if (callee.kind === ts.SyntaxKind.ImportKeyword) return NONE;
    if (ts.isIdentifier(callee) && READONLY_GLOBALS.has(callee.text) && this.an.isGlobal(callee, callee.text)) return NONE;
    // new Map(entries) copies; only primitive values are ever read back (Analyzer.lookupMethod).
    if (ts.isIdentifier(callee) && ts.isNewExpression(call) && (callee.text === 'Map' || callee.text === 'Set') && this.an.isGlobal(callee, callee.text)) {
      // The copy shares the objects: elements of a Set, values of a Map.
      const shared = this.contextOf(call).some((e) => e.deep || e.path.length > 1);
      return shared ? [{ path: callee.text === 'Map' ? ['*', '1'] : ['*'], deep: true, node: call }] : NONE;
    }
    if (ts.isPropertyAccessExpression(callee)) {
      const base = unwrap(callee.expression);
      const name = callee.name.text;
      if (ts.isIdentifier(base) && !this.an.declarationOf(base).decl) {
        if (READONLY_GLOBALS.has(base.text)) return NONE;
        if (base.text === 'Object' || base.text === 'Reflect') {
          if (index === 0 && OBJECT_IDENTITY.has(name)) return this.contextOf(call);
          if (index === 0 && OBJECT_WRITERS.has(name)) return [{ path: ['*'], deep: false, node: call }, ...this.contextOf(call)];
          // Object.assign copies the property values of its sources into the target.
          if (index > 0 && name === 'assign') return [{ path: ['*'], deep: true, node: call }];
          return NONE;
        }
      }
    }
    const f = this.an.evaluateShared(call.expression);
    if (f?.k === 'org') return NONE;
    let fn: ts.SignatureDeclaration | undefined;
    if (f?.k === 'func') fn = f.node;
    else if (f?.k === 'cls' && ts.isNewExpression(call)) {
      fn = f.node.members.find(ts.isConstructorDeclaration);
      if (!fn) return f.node.heritageClauses ? escaped : NONE;
    }
    // `logger.info(opts)`: logging is taken as read-only unless the project defines the method.
    if (!fn && !f && ts.isPropertyAccessExpression(callee) && LOG_METHODS.has(callee.name.text) && this.isLogger(callee.expression)) return NONE;
    if (!fn || usesArguments(fn)) return escaped;
    const params = fn.parameters.filter((x) => !(ts.isIdentifier(x.name) && x.name.text === 'this'));
    const param = params[index];
    if (!param) return params.at(-1)?.dotDotDotToken ? escaped : NONE;
    if (param.dotDotDotToken) return escaped;
    const uses = this.bindingUse(param.name);
    // constructor(private readonly opts: Options)
    return ts.isConstructorDeclaration(fn) && ts.isParameterPropertyDeclaration(param, fn) && ts.isIdentifier(param.name)
      ? [...uses, ...this.fieldUses(param.getSourceFile(), param.name.text)]
      : uses;
  }

  /** Named like a logger, or created by a logging package. */
  private isLogger(receiver: ts.Expression): boolean {
    let x = unwrap(receiver);
    const name = ts.isIdentifier(x) ? x.text : ts.isPropertyAccessExpression(x) ? x.name.text : '';
    if (/log(ger|ging)?$/i.test(name)) return true;
    for (let hops = 0; hops < 8; hops++) {
      while (ts.isCallExpression(x) || ts.isPropertyAccessExpression(x)) {
        const spec = ts.isCallExpression(x) && ts.isIdentifier(x.expression) && x.expression.text === 'require' ? x.arguments[0] : undefined;
        if (spec && ts.isStringLiteral(spec)) return LOGGER_PACKAGES.has(spec.text);
        x = unwrap(x.expression);
      }
      if (!ts.isIdentifier(x)) return false;
      let d: ts.Node | undefined = this.an.declarationOf(x).decl;
      if (d && ts.isVariableDeclaration(d) && d.initializer) {
        x = unwrap(d.initializer);
        continue;
      }
      while (d && !ts.isImportDeclaration(d)) d = d.parent;
      return !!d && ts.isStringLiteral(d.moduleSpecifier) && LOGGER_PACKAGES.has(d.moduleSpecifier.text);
    }
    return false;
  }

  private symbolUses(sym: ts.Symbol, name: string): readonly Effect[] {
    const at = sym.declarations?.[0];
    if (!at) return NONE;
    return this.memo(sym, at, () => {
      const out: Effect[] = [];
      for (const sf of new Set(sym.declarations!.map((d) => d.getSourceFile()))) {
        for (const id of this.occurrences(sf, name, sym)) {
          if (++this.uses > MAX_TOTAL_USES) {
            this.an.cutoffs++;
            return unknownUses(sf);
          }
          const p = id.parent;
          const declares = (ts.isVariableDeclaration(p) || ts.isBindingElement(p) || ts.isParameter(p) || ts.isFunctionDeclaration(p)) && p.name === id;
          if (!declares) out.push(...this.contextOf(id));
          else if (ts.getCombinedModifierFlags(p as ts.Declaration) & ts.ModifierFlags.Export) out.push(...this.exportUses(sf, id.text));
        }
      }
      return out;
    });
  }

  /** Uses of an export in the files that import it. */
  private exportUses(sf: ts.SourceFile, name: string | undefined): readonly Effect[] {
    return this.memo(`${sf.fileName}\0${name ?? ''}`, sf, () => {
      const out: Effect[] = [];
      for (const b of this.an.importersOf(sf)) {
        let key: string | undefined;
        if (b.name !== undefined && b.name !== '*') {
          // A named import of `module.exports = object` is a property of the object.
          if (name !== undefined && b.name !== name) continue;
          if (name === undefined && b.name !== 'default') key = b.name;
        }
        let uses: readonly Effect[];
        if (b.local) uses = this.bindingUse(b.local);
        else uses = this.exportUses(b.via!.sf, b.via!.name === '*' ? name : b.via!.name);
        if (key !== undefined) uses = prefix(uses, key);
        // import * as ns: the export is a property of the namespace.
        if (b.name === undefined && name !== undefined) uses = slice(uses, name);
        out.push(...uses);
      }
      for (const call of this.requires.get(sf) ?? []) {
        const uses = this.contextOf(call);
        out.push(...(name === undefined ? uses : slice(uses, name)));
      }
      // `import { o } from '@/cfg'` may name this export: its writes count, nothing else.
      for (const b of this.an.unresolvedImports(name)) {
        const uses = b.module ? this.bindingUse(b.local) : prefix(this.bindingUse(b.local), b.name);
        out.push(...(name === undefined ? uses : b.module ? slice(uses, name) : slice(uses, b.name)).filter((e) => !e.deep));
      }
      return out;
    });
  }

  /** Uses of `<receiver>.<name>` in the file that declares the field. */
  private fieldUses(sf: ts.SourceFile, name: string): readonly Effect[] {
    return this.memo(`${sf.fileName}\0.${name}`, sf, () => {
      const nodes = [...(this.fileIndex(sf).members.get(name) ?? [])];
      // `this.<name>` in subclasses that live in other files.
      for (const d of this.an.subclassesOutside(sf)) {
        for (const e of this.fileIndex(d.getSourceFile()).members.get(name) ?? []) {
          if (e.pos >= d.pos && e.end <= d.end && (e as ts.PropertyAccessExpression).expression.kind === ts.SyntaxKind.ThisKeyword) nodes.push(e);
        }
      }
      return nodes.flatMap((e) => [...this.contextOf(e)]);
    });
  }

  /** Writes to direct properties through `this` (also through an alias of it) in a class or object literal. */
  private thisWrites(container: ts.ClassLikeDeclaration | ts.ObjectLiteralExpression): readonly Effect[] {
    const hit = this.thisCache.get(container);
    if (hit) return hit;
    const nodes = this.fileIndex(container.getSourceFile()).thisNodes.get(container);
    if (!nodes) return NONE;
    const before = this.an.cutoffs;
    const out = nodes.flatMap((t) => this.contextOf(t).filter((e) => !e.deep && e.path.length === 1));
    // Asked from outside, nothing is being collected that could be missing here.
    if (this.depth === 0 || this.an.cutoffs === before) this.thisCache.set(container, out);
    return out;
  }

  // ---- per-file index ----------------------------------------------------------------------------

  private fileIndex(sf: ts.SourceFile): FileIndex {
    let ix = this.files.get(sf);
    if (ix) return ix;
    ix = { names: new Map(), bySymbol: new Map(), members: new Map(), thisNodes: new Map(), thisMembers: new Map() };
    const add = <K, V>(m: Map<K, V[]>, k: K, v: V): void => {
      const list = m.get(k);
      if (list) list.push(v);
      else m.set(k, [v]);
    };
    const visit = (n: ts.Node): void => {
      if (ts.isIdentifier(n)) {
        if (!(ts.isPropertyAccessExpression(n.parent) && n.parent.name === n)) add(ix.names, n.text, n);
      } else if (ts.isPropertyAccessExpression(n)) add(ix.members, n.name.text, n);
      else if (n.kind === ts.SyntaxKind.ThisKeyword) {
        const p = n.parent;
        const access = (ts.isPropertyAccessExpression(p) || ts.isElementAccessExpression(p)) && p.expression === n ? p : undefined;
        const c = thisContainer(n);
        if (c && (!access || isWriteTarget(access))) add(ix.thisNodes, c.node as ts.Node, n as ts.Expression);
        if (c && access && ts.isObjectLiteralExpression(c.node)) {
          let byName = ix.thisMembers.get(c.node);
          if (!byName) ix.thisMembers.set(c.node, (byName = new Map()));
          add(byName, ts.isPropertyAccessExpression(access) ? access.name.text : '*', access as ts.Expression);
        }
      }
      ts.forEachChild(n, visit);
    };
    visit(sf);
    this.files.set(sf, ix);
    return ix;
  }

  private occurrences(sf: ts.SourceFile, name: string, sym: ts.Symbol): readonly ts.Identifier[] {
    const ix = this.fileIndex(sf);
    let by = ix.bySymbol.get(name);
    if (!by) {
      ix.bySymbol.set(name, (by = new Map()));
      for (const id of ix.names.get(name) ?? []) {
        const s = this.an.declarationOf(id).sym;
        if (!s) continue;
        const list = by.get(s);
        if (list) list.push(id);
        else by.set(s, [id]);
      }
    }
    return by.get(sym) ?? [];
  }
}

/** Places where a value is only read, tested or named. */
function isHarmless(n: ts.Node, p: ts.Node): boolean {
  if (ts.isExpressionStatement(p) || ts.isIfStatement(p) || ts.isWhileStatement(p) || ts.isDoStatement(p) || ts.isForStatement(p)) return true;
  if (ts.isSwitchStatement(p) || ts.isCaseClause(p) || ts.isForInStatement(p)) return true;
  if (ts.isTypeOfExpression(p) || ts.isVoidExpression(p) || ts.isDeleteExpression(p) || ts.isPrefixUnaryExpression(p) || ts.isPostfixUnaryExpression(p)) return true;
  if (ts.isElementAccessExpression(p) || ts.isComputedPropertyName(p)) return true; // used as a key
  if (ts.isTemplateSpan(p)) return !ts.isTaggedTemplateExpression(p.parent.parent);
  if (ts.isTypeNode(p) || ts.isQualifiedName(p)) return true;
  if (ts.isImportClause(p) || ts.isImportSpecifier(p) || ts.isNamespaceImport(p)) return true;
  return (p as { name?: ts.Node }).name === n; // the name of a declaration
}

/** `arguments[0]` reaches a parameter without its name. */
function usesArguments(fn: ts.SignatureDeclaration): boolean {
  const visit = (n: ts.Node): boolean => {
    if (ts.isIdentifier(n) && n.text === 'arguments') return true;
    if (ts.isFunctionDeclaration(n) || ts.isFunctionExpression(n) || ts.isClassLike(n)) return false;
    return ts.forEachChild(n, visit) ?? false;
  };
  const body = (fn as ts.FunctionLikeDeclaration).body;
  return !!body && visit(body);
}

/** `n` is assigned to: `n = x`, `n++`, `delete n`, `[n] = x`, `for (n of x)`. */
function isWriteTarget(n: ts.Node): boolean {
  const p = n.parent;
  if (ts.isBinaryExpression(p)) {
    const k = p.operatorToken.kind;
    if (p.left !== n || k < ts.SyntaxKind.FirstAssignment || k > ts.SyntaxKind.LastAssignment) return false;
    return true;
  }
  if (ts.isPrefixUnaryExpression(p) || ts.isPostfixUnaryExpression(p)) {
    return p.operator === ts.SyntaxKind.PlusPlusToken || p.operator === ts.SyntaxKind.MinusMinusToken;
  }
  if (ts.isDeleteExpression(p)) return true;
  if (ts.isForInStatement(p) || ts.isForOfStatement(p)) return p.initializer === n;
  // Destructuring assignment: the pattern is an object or array literal on the left.
  if (ts.isPropertyAssignment(p) && p.initializer === n) return isWriteTarget(p.parent);
  if (ts.isShorthandPropertyAssignment(p) || ts.isSpreadAssignment(p)) return isWriteTarget(p.parent);
  if (ts.isArrayLiteralExpression(p) || ts.isSpreadElement(p)) return isWriteTarget(p);
  if (ts.isParenthesizedExpression(p)) return isWriteTarget(p);
  return false;
}
