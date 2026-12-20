// Static evaluation of JS/TS expressions with the TypeScript Compiler API.
//
// The TypeChecker is used as a scope resolver: every identifier is mapped to its
// declaration, and the declaration is traced back (syntactically) to a constant, to an
// import/require of a known module specifier or to the global WebCrypto object. The
// crypto libraries are not installed in scanned repositories, so nothing relies on
// their type declarations. Scanned code is only parsed, never executed.
//
// One evaluator serves both sides of a call: the callee evaluates to an `org` value
// (an exported API of a tracked library), arguments to constants. Anything that is not
// certain evaluates to undefined; the caller then reports UNRESOLVED.

import ts from 'typescript';
import { Effects, type Effect } from './effects.js';
import { bytesOfCall, bytesOfNew, subtleKey, type BytesKind } from './keymaterial.js';
import { cjsExportTarget, isRelative, readExports, resolveRelative, type ModuleExports } from './modules.js';
import { callResult, extend, GLOBAL_OBJECTS, isPromisify, moduleOrigin, newResult, NODE_CRYPTO_COMPATIBLE, sameOrigin, type Origin } from './origins.js';

export type { Origin } from './origins.js';

// ---- abstract values ------------------------------------------------------------------

export type Val =
  | { k: 'str'; v: string }
  | { k: 'num'; v: number }
  | { k: 'bool'; v: boolean }
  | { k: 'null' }
  | { k: 'undef' }
  /**
   * A constant object: literals applied in order (Object.assign has several). `made` are
   * the expressions that created the object itself, `omit` the keys a rest binding left out.
   */
  | { k: 'obj'; layers: readonly ts.ObjectLiteralExpression[]; made: readonly ts.Expression[]; omit?: ReadonlySet<string> }
  /** A constant array: element expressions, spreads already expanded (undefined = hole). */
  | { k: 'arr'; items: readonly (ts.Expression | undefined)[]; made: ts.Expression }
  /** new Map([[key, value], ...]) */
  | { k: 'map'; entries: Val; made: ts.Expression }
  | { k: 'func'; node: ts.FunctionLikeDeclaration }
  | { k: 'org'; o: Origin }
  | { k: 'mod'; sf: ts.SourceFile }
  | { k: 'cls'; node: ts.ClassLikeDeclaration }
  | { k: 'inst'; node: ts.ClassLikeDeclaration }
  /** Key material of a known length (CONVENTIONS section 11.3). */
  | { k: 'bytes'; of: BytesKind; n: number; made: ts.Expression }
  /** An object returned by a project function: only the libraries it carries are read. */
  | { k: 'bag'; obj: Val }
  | { k: 'scope'; sym: ts.Symbol }; // enum or namespace

/** Result of a property lookup on a constant object. */
export type PropResult = { present: false } | { present: true; value: Val | undefined };

const UNKNOWN: PropResult = { present: true, value: undefined };
const UNDEF: Val = { k: 'undef' };
const org = (o: Origin | undefined): Val | undefined => o && { k: 'org', o };

const MAX_DEPTH = 40;
/** Evaluation steps allowed per call site (beginCallSite); beyond it -> unresolved. */
export const MAX_EVAL_STEPS = 10000;
const MAX_SHARED_STEPS = 20_000_000;
/** Folded strings longer than this are unresolved (never truncated or guessed). */
export const MAX_STRING_LENGTH = 256;
/** Arrays with more elements than this are unresolved. */
export const MAX_ARRAY_ITEMS = 1000;
/** Arguments are read up to this position when an unknown spread precedes them. */
const MAX_ARGS = 16;

/** Helpers that compilers emit around require() for ES module interop. */
const INTEROP_HELPERS = new Set(['__importDefault', '__importStar', '_interopRequireDefault', '_interopRequireWildcard', '__toESM']);
const IDENTITY_OBJECT_METHODS = new Set(['freeze', 'seal', 'preventExtensions']);

function strVal(v: string): Val | undefined {
  return v.length > MAX_STRING_LENGTH ? undefined : { k: 'str', v };
}

/** Objects taken out of a collection by a method call are not followed: drop them. */
function primitive(v: Val | undefined): Val | undefined {
  return v?.k === 'str' || v?.k === 'num' ? v : undefined;
}

export function unwrap(e: ts.Expression): ts.Expression {
  for (;;) {
    if (ts.isParenthesizedExpression(e) || ts.isNonNullExpression(e) || ts.isAsExpression(e) || ts.isSatisfiesExpression(e) || ts.isTypeAssertionExpression(e)) {
      e = e.expression;
    } else return e;
  }
}

function isConstDeclaration(decl: ts.VariableDeclaration): boolean {
  const list = decl.parent;
  return ts.isVariableDeclarationList(list) && (list.flags & ts.NodeFlags.Const) !== 0;
}

const ambientCache = new WeakMap<ts.Declaration, boolean>();

function isAmbient(decl: ts.Declaration): boolean {
  let v = ambientCache.get(decl);
  if (v === undefined) ambientCache.set(decl, (v = computeAmbient(decl)));
  return v;
}

function computeAmbient(decl: ts.Declaration): boolean {
  if (decl.getSourceFile().isDeclarationFile) return true;
  let n: ts.Node | undefined = decl;
  while (n) {
    if (ts.canHaveModifiers(n) && ts.getModifiers(n)?.some((m) => m.kind === ts.SyntaxKind.DeclareKeyword)) return true;
    if (ts.isSourceFile(n)) break;
    n = n.parent;
  }
  return false;
}

function propName(name: ts.PropertyName | ts.BindingName | ts.ModuleExportName): string | undefined {
  if (ts.isIdentifier(name) || ts.isStringLiteral(name) || ts.isNoSubstitutionTemplateLiteral(name) || ts.isPrivateIdentifier(name)) return name.text;
  if (ts.isNumericLiteral(name)) return String(Number(name.text));
  return undefined;
}

function hasModifier(n: ts.Node, kind: ts.SyntaxKind): boolean {
  return ts.canHaveModifiers(n) && (ts.getModifiers(n)?.some((m) => m.kind === kind) ?? false);
}

/** Every path through `s` ends in `return` or `throw`. */
function terminates(s: ts.Statement): boolean {
  if (ts.isReturnStatement(s) || ts.isThrowStatement(s)) return true;
  if (ts.isBlock(s)) return s.statements.some(terminates);
  if (ts.isIfStatement(s)) return s.elseStatement !== undefined && terminates(s.thenStatement) && terminates(s.elseStatement);
  if (ts.isTryStatement(s)) {
    if (s.finallyBlock && terminates(s.finallyBlock)) return true;
    return terminates(s.tryBlock) && (!s.catchClause || terminates(s.catchClause.block));
  }
  if (ts.isSwitchStatement(s)) {
    const clauses = s.caseBlock.clauses;
    const breaks = (n: ts.Node): boolean => ts.isBreakStatement(n) || (!ts.isFunctionLike(n) && (ts.forEachChild(n, breaks) ?? false));
    return clauses.some(ts.isDefaultClause) && !breaks(s.caseBlock) && (clauses.at(-1)?.statements.some(terminates) ?? false);
  }
  return false;
}

/** The expressions a function returns; undefined if it can also end without a value. */
export function returnedExpressions(body: ts.ConciseBody): ts.Expression[] | undefined {
  if (!ts.isBlock(body)) return [body];
  if (!terminates(body)) return undefined;
  const out: ts.Expression[] = [];
  let bare = false;
  const visit = (n: ts.Node): void => {
    if (ts.isFunctionLike(n) || ts.isClassLike(n)) return;
    if (ts.isReturnStatement(n)) {
      if (n.expression) out.push(n.expression);
      else bare = true;
    }
    ts.forEachChild(n, visit);
  };
  ts.forEachChild(body, visit);
  return bare ? undefined : out;
}

function sameBinding(a: Val, b: Val): boolean {
  if (a.k === 'org' && b.k === 'org') return sameOrigin(a.o, b.o);
  return a.k === 'bag' && b.k === 'bag' && a.obj.k === 'obj' && b.obj.k === 'obj' && a.obj.made[0] === b.obj.made[0];
}

/** The value of a function whose body is `return <expr>` and nothing else. */
function singleReturn(fn: ts.FunctionLikeDeclaration): ts.Expression | undefined {
  const body = fn.body;
  if (!body || !ts.isBlock(body) || body.statements.length !== 1) return undefined;
  const s = body.statements[0]!;
  return ts.isReturnStatement(s) ? s.expression : undefined;
}

/** Position of the own property definitions of an object literal. */
interface LiteralIndex {
  last: Map<string, { prop: ts.ObjectLiteralElementLike; at: number }>;
  /** Spreads and computed names: what they define is only known after evaluation. */
  barriers: { prop: ts.ObjectLiteralElementLike; at: number }[];
  hasProto: boolean;
}

export interface ImportBinding {
  /** Local name bound by the import; undefined for a re-export. */
  local?: ts.Identifier;
  /** Re-exporting file and exported name ('*' = all names). */
  via?: { sf: ts.SourceFile; name: string };
  /** Imported name, or undefined for the whole module. */
  name: string | undefined;
}

/** A binding of a non-relative import that names no file of the project. */
export interface UnresolvedImport {
  local: ts.BindingName;
  /** Imported name; unused when `module`. */
  name: string;
  /** The binding is the whole module. */
  module: boolean;
}

export class Analyzer {
  readonly checker: ts.TypeChecker;
  readonly effects: Effects;
  /** The call being analyzed: an object that escapes only after it is still intact. */
  site: ts.Node | undefined;
  private readonly files = new Map<string, ts.SourceFile>();
  private readonly reassigned = new Set<ts.Symbol>();
  /** Values assigned with `=` after the declaration; null if there are other writes too. */
  private readonly assigned = new Map<ts.Symbol, ts.Expression[] | null>();
  /** Names of properties written through something other than `this`. */
  private readonly writtenNames = new Set<string>();
  /** Names of readonly class fields: only these are looked up by the type of a receiver. */
  private readonly readonlyFields = new Set<string>();
  private readonly cjsWrites = new Map<ts.SourceFile, ts.BinaryExpression[]>();
  private readonly derivedClasses: ts.ClassLikeDeclaration[] = [];
  private subclasses: Map<ts.Node, ts.ClassLikeDeclaration[]> | undefined;
  private readonly exportsCache = new Map<ts.SourceFile, ModuleExports>();
  private readonly importers = new Map<ts.SourceFile, ImportBinding[]>();
  private readonly unresolved: UnresolvedImport[] = [];
  private readonly unresolvedByName = new Map<string | undefined, UnresolvedImport[]>();
  private readonly literalCache = new WeakMap<ts.Node, LiteralIndex>();
  private readonly activeExports = new Set<string>();
  private depth = 0;
  private readonly returns = new Map<ts.Node, Val | undefined>();
  /** As `returns`, for calls whose result is awaited: a promise gives what it resolves to. */
  private readonly awaitedReturns = new Map<ts.Node, Val | undefined>();
  private readonly activeReturns = new Set<ts.Node>();
  // Constant evaluation is memoized per expression node for the whole scan, so a
  // chain like `const a1 = a0 + a0; const a2 = a1 + a1; ...` is evaluated linearly.
  // Only results that did not hit a limit, a cycle or a rule that depends on the call
  // site are cached: those are pure functions of the node, so the cache never changes
  // an answer.
  private readonly evalCache = new Map<ts.Node, Val | undefined>();
  private readonly active = new Set<ts.Node>();
  private steps = 0;
  private sharedSteps = 0;
  /** Counts results that must not be cached. */
  cutoffs = 0;

  constructor(readonly program: ts.Program) {
    this.checker = program.getTypeChecker();
    this.effects = new Effects(this);
    for (const sf of program.getSourceFiles()) this.files.set(sf.fileName, sf);
    for (const sf of program.getSourceFiles()) this.index(sf);
  }

  // ---- program-wide index ---------------------------------------------------------------

  symbolOf(node: ts.Node): ts.Symbol | undefined {
    try {
      const s = this.checker.getSymbolAtLocation(node);
      // `export const x` has a local and an export symbol: always use the latter.
      return s && this.checker.getExportSymbolOfSymbol(s);
    } catch (e) {
      if (e instanceof RangeError) throw e; // stack exhausted: the file is reported as skipped
      return undefined;
    }
  }

  private markReassigned(id: ts.Identifier, value: ts.Expression | null): void {
    const s = ts.isShorthandPropertyAssignment(id.parent) ? this.checker.getShorthandAssignmentValueSymbol(id.parent) : this.symbolOf(id);
    if (!s) return;
    const list = this.assigned.get(s);
    if (!value || list === null) this.assigned.set(s, null);
    else if (list) list.push(value);
    else this.assigned.set(s, [value]);
    this.reassigned.add(s);
  }

  /** Records an assignment target; `value` is the assigned expression if it is simple. */
  private markTarget(e: ts.Expression, value: ts.Expression | null): void {
    e = unwrap(e);
    if (ts.isIdentifier(e)) this.markReassigned(e, value);
    else if (ts.isPropertyAccessExpression(e)) {
      if (e.expression.kind !== ts.SyntaxKind.ThisKeyword) this.writtenNames.add(e.name.text);
    } else if (ts.isElementAccessExpression(e)) {
      const arg = e.argumentExpression;
      if (e.expression.kind !== ts.SyntaxKind.ThisKeyword && ts.isStringLiteralLike(arg)) this.writtenNames.add(arg.text);
    } else if (ts.isObjectLiteralExpression(e)) {
      for (const prop of e.properties) {
        if (ts.isPropertyAssignment(prop)) this.markTarget(prop.initializer, null);
        else if (ts.isShorthandPropertyAssignment(prop)) this.markReassigned(prop.name, null);
        else if (ts.isSpreadAssignment(prop)) this.markTarget(prop.expression, null);
      }
    } else if (ts.isArrayLiteralExpression(e)) {
      for (const el of e.elements) {
        if (ts.isSpreadElement(el)) this.markTarget(el.expression, null);
        else if (!ts.isOmittedExpression(el)) this.markTarget(el, null);
      }
    } else if (ts.isBinaryExpression(e) && e.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
      this.markTarget(e.left, null); // default value in a destructuring pattern
    }
  }

  private addImporter(from: ts.SourceFile, spec: string, b: ImportBinding): void {
    const target = this.projectFile(from, spec);
    if (!target) {
      if (b.local && !isRelative(spec) && !moduleOrigin(spec)) this.unresolved.push({ local: b.local, name: b.name ?? '', module: b.name === undefined });
      return;
    }
    const list = this.importers.get(target);
    if (list) list.push(b);
    else this.importers.set(target, [b]);
  }

  private indexImport(sf: ts.SourceFile, n: ts.Node): void {
    if (ts.isImportDeclaration(n) && ts.isStringLiteral(n.moduleSpecifier) && n.importClause) {
      const spec = n.moduleSpecifier.text;
      const c = n.importClause;
      if (c.name) this.addImporter(sf, spec, { local: c.name, name: 'default' });
      if (c.namedBindings && ts.isNamespaceImport(c.namedBindings)) this.addImporter(sf, spec, { local: c.namedBindings.name, name: undefined });
      else if (c.namedBindings && ts.isNamedImports(c.namedBindings)) {
        for (const el of c.namedBindings.elements) this.addImporter(sf, spec, { local: el.name, name: (el.propertyName ?? el.name).text });
      }
    } else if (ts.isImportEqualsDeclaration(n) && ts.isExternalModuleReference(n.moduleReference) && ts.isStringLiteral(n.moduleReference.expression)) {
      this.addImporter(sf, n.moduleReference.expression.text, { local: n.name, name: undefined });
    } else if (ts.isExportDeclaration(n) && n.moduleSpecifier && ts.isStringLiteral(n.moduleSpecifier)) {
      const spec = n.moduleSpecifier.text;
      if (!n.exportClause) this.addImporter(sf, spec, { via: { sf, name: '*' }, name: '*' });
      else if (ts.isNamespaceExport(n.exportClause)) this.addImporter(sf, spec, { via: { sf, name: n.exportClause.name.text }, name: undefined });
      else for (const el of n.exportClause.elements) this.addImporter(sf, spec, { via: { sf, name: el.name.text }, name: (el.propertyName ?? el.name).text });
    } else if (ts.isCallExpression(n) && n.arguments.length === 1) {
      const spec = this.requireSpecifier(n);
      const at = spec !== undefined && resolveRelative(sf.fileName, spec, (f) => this.files.has(f));
      if (at) this.effects.addRequire(this.files.get(at)!, n);
      else if (spec !== undefined && !isRelative(spec) && !moduleOrigin(spec) && ts.isVariableDeclaration(n.parent)) {
        this.unresolved.push({ local: n.parent.name, name: '', module: true });
      }
    }
  }

  private index(sf: ts.SourceFile): void {
    const writes: ts.BinaryExpression[] = [];
    const visit = (n: ts.Node): void => {
      if (ts.isBinaryExpression(n)) {
        const k = n.operatorToken.kind;
        if (k >= ts.SyntaxKind.FirstAssignment && k <= ts.SyntaxKind.LastAssignment) {
          this.markTarget(n.left, k === ts.SyntaxKind.EqualsToken ? n.right : null);
          if (cjsExportTarget(n.left)) writes.push(n);
        }
      } else if (ts.isPrefixUnaryExpression(n) || ts.isPostfixUnaryExpression(n)) {
        if (n.operator === ts.SyntaxKind.PlusPlusToken || n.operator === ts.SyntaxKind.MinusMinusToken) this.markTarget(n.operand, null);
      } else if (ts.isDeleteExpression(n)) {
        this.markTarget(n.expression, null);
      } else if ((ts.isForInStatement(n) || ts.isForOfStatement(n)) && !ts.isVariableDeclarationList(n.initializer)) {
        this.markTarget(n.initializer, null);
      } else if (ts.isClassLike(n)) {
        if (n.heritageClauses?.some((h) => h.token === ts.SyntaxKind.ExtendsKeyword)) this.derivedClasses.push(n);
      } else if (ts.isPropertyDeclaration(n)) {
        const name = propName(n.name);
        if (name !== undefined && hasModifier(n, ts.SyntaxKind.ReadonlyKeyword)) this.readonlyFields.add(name);
      }
      this.indexImport(sf, n);
      ts.forEachChild(n, visit);
    };
    visit(sf);
    if (writes.length > 0) this.cjsWrites.set(sf, writes);
  }

  importersOf(sf: ts.SourceFile): readonly ImportBinding[] {
    return this.importers.get(sf) ?? [];
  }

  /** Unresolved imports that may bind the export `name` (undefined = the module object). */
  unresolvedImports(name: string | undefined): readonly UnresolvedImport[] {
    let list = this.unresolvedByName.get(name);
    if (!list) {
      list = this.unresolved.filter((b) => name === undefined || b.module || b.name === name);
      this.unresolvedByName.set(name, list);
    }
    return list;
  }

  /** Classes in other files that extend (also indirectly) a class of `sf`. */
  subclassesOutside(sf: ts.SourceFile): ts.ClassLikeDeclaration[] {
    return this.derivedClasses.filter((d) => {
      if (d.getSourceFile() === sf) return false;
      let c = this.baseClass(d);
      for (let hops = 0; c && hops < 10; hops++, c = this.baseClass(c)) if (c.getSourceFile() === sf) return true;
      return false;
    });
  }

  // ---- symbol helpers ---------------------------------------------------------------------

  /** Declaration an identifier refers to; undefined for globals / unknown names. */
  declarationOf(id: ts.Identifier): { decl?: ts.Declaration; sym?: ts.Symbol } {
    let sym: ts.Symbol | undefined;
    // In `{ x }` the name resolves to the new property; the value is the variable x.
    if (ts.isShorthandPropertyAssignment(id.parent)) sym = this.checker.getShorthandAssignmentValueSymbol(id.parent);
    else if (ts.isExportSpecifier(id.parent)) sym = this.checker.getExportSpecifierLocalTargetSymbol(id.parent);
    else sym = this.symbolOf(id);
    if (!sym) return {};
    sym = this.checker.getExportSymbolOfSymbol(sym);
    const decls = sym.declarations ?? [];
    if (decls.length === 0 || decls.every(isAmbient)) return { sym };
    return { decl: sym.valueDeclaration ?? decls[0]!, sym };
  }

  isReassigned(sym: ts.Symbol): boolean {
    return this.reassigned.has(sym);
  }

  /** `let`/`var` with an initializer that is never reassigned behaves like `const`. */
  isStableBinding(decl: ts.VariableDeclaration | ts.BindingElement, sym: ts.Symbol | undefined): boolean {
    let root: ts.Node = decl;
    while (ts.isBindingElement(root) || ts.isObjectBindingPattern(root) || ts.isArrayBindingPattern(root)) root = root.parent;
    const s = sym ?? (ts.isIdentifier(decl.name) ? this.symbolOf(decl.name) : undefined);
    if (ts.isParameter(root)) return s !== undefined && !this.reassigned.has(s);
    if (!ts.isVariableDeclaration(root)) return false;
    const list = root.parent;
    if (!ts.isVariableDeclarationList(list)) return false;
    // for (const x of ...) / for (let x in ...) bindings take many values.
    if (ts.isForOfStatement(list.parent) || ts.isForInStatement(list.parent)) return false;
    if (isConstDeclaration(root)) return true;
    // `var x = 1; var x = 2;` is one symbol with two values.
    if (s === undefined || this.reassigned.has(s)) return false;
    const defines = (d: ts.Declaration): boolean =>
      d === decl || ts.isBindingElement(d) || ts.isParameter(d) || ts.isFunctionDeclaration(d) || (ts.isVariableDeclaration(d) && d.initializer !== undefined);
    return (s.declarations ?? []).filter(defines).length <= 1;
  }

  private projectFile(from: ts.SourceFile, spec: string): ts.SourceFile | undefined {
    const f = resolveRelative(from.fileName, spec, (x) => this.files.has(x));
    return f === undefined ? undefined : this.files.get(f);
  }

  /** Specifier of `require('x')` / `import('x')`. */
  private requireSpecifier(e: ts.CallExpression): string | undefined {
    const arg = e.arguments[0];
    if (!arg || !ts.isStringLiteralLike(arg)) return undefined;
    if (e.expression.kind === ts.SyntaxKind.ImportKeyword) return arg.text;
    const callee = unwrap(e.expression);
    if (ts.isIdentifier(callee)) {
      const { decl } = this.declarationOf(callee);
      if (!decl) return callee.text === 'require' ? arg.text : undefined;
      if (!ts.isVariableDeclaration(decl)) return undefined; // a local function called `require`
      // const require = createRequire(import.meta.url)
      const v = this.evaluate(callee);
      return v?.k === 'org' && v.o.mod === 'node:module' && v.o.path[0] === '#require' ? arg.text : undefined;
    }
    if (ts.isPropertyAccessExpression(callee) && callee.name.text === 'getBuiltinModule') {
      const base = unwrap(callee.expression);
      if (ts.isIdentifier(base) && base.text === 'process' && !this.declarationOf(base).decl) return arg.text;
    }
    return undefined;
  }

  // ---- project modules ----------------------------------------------------------------------

  private exportsOf(sf: ts.SourceFile): ModuleExports {
    let m = this.exportsCache.get(sf);
    if (!m) this.exportsCache.set(sf, (m = readExports(sf, this.cjsWrites.get(sf) ?? [])));
    return m;
  }

  /** Value of `require('./file')` or of a namespace import. */
  private moduleValue(sf: ts.SourceFile): Val | undefined {
    const m = this.exportsOf(sf);
    if (m.uncertain.has('*')) return undefined;
    if (m.whole && m.named.size === 0 && m.uncertain.size === 0) return this.guardExport(sf, '=', () => this.evaluate(m.whole!));
    return { k: 'mod', sf };
  }

  /** Export lookups can be circular (files that re-export each other). */
  private guardExport(sf: ts.SourceFile, name: string, f: () => Val | undefined): Val | undefined {
    const key = `${sf.fileName}\0${name}`;
    if (this.activeExports.has(key) || this.activeExports.size > MAX_DEPTH) {
      this.cutoffs++;
      return undefined;
    }
    this.activeExports.add(key);
    try {
      return f();
    } finally {
      this.activeExports.delete(key);
    }
  }

  private moduleMember(sf: ts.SourceFile, name: string): Val | undefined {
    return this.guardExport(sf, name, () => {
      const m = this.exportsOf(sf);
      const e = m.es.get(name);
      if (e) {
        if (e.k === 'expr') return this.evaluate(e.expr);
        if (e.k === 'decl') return this.evaluateIdentifier(e.name);
        return this.importedValue(sf, e.spec, e.k === 'from' ? e.name : undefined);
      }
      if (m.uncertain.has(name) || m.uncertain.has('*')) return undefined;
      const named = m.named.get(name);
      if (named) return this.effects.exportMayChange(sf, name) ? undefined : this.evaluate(named);
      if (m.whole) {
        const whole = this.evaluate(m.whole);
        return name === 'default' ? whole : whole && this.member(whole, name);
      }
      if (name === 'default') return m.named.size > 0 ? { k: 'mod', sf } : undefined;
      for (const spec of m.stars) {
        const v = this.importedValue(sf, spec, name);
        if (v) return v;
      }
      return undefined;
    });
  }

  /** `name` imported from `spec` (undefined = the whole module). */
  private importedValue(from: ts.SourceFile, spec: string, name: string | undefined): Val | undefined {
    const o = moduleOrigin(spec);
    if (o) return org(name === undefined ? o : extend(o, name));
    const sf = this.projectFile(from, spec);
    if (!sf) return undefined;
    return name === undefined ? this.moduleValue(sf) : this.moduleMember(sf, name);
  }

  // ---- evaluation -----------------------------------------------------------------------------

  /** Starts a fresh evaluation step budget (one per analyzed call expression). */
  beginCallSite(site?: ts.Node): void {
    this.steps = 0;
    this.site = site;
  }

  /**
   * Evaluation on behalf of the effects index. Its results are shared by all call sites,
   * so it does not use up the budget of the one that happens to ask first; the total for
   * the whole scan is limited instead.
   */
  evaluateShared(e: ts.Expression): Val | undefined {
    if (this.sharedSteps > MAX_SHARED_STEPS) {
      this.cutoffs++;
      return undefined;
    }
    const saved = this.steps;
    this.steps = 0;
    try {
      return this.evaluate(e);
    } finally {
      this.sharedSteps += this.steps;
      this.steps = saved;
    }
  }

  /** Spends `n` steps; false once the budget of this call site is used up. */
  private spend(n: number): boolean {
    this.steps += n;
    if (this.steps <= MAX_EVAL_STEPS) return true;
    this.cutoffs++;
    return false;
  }

  /** The tracked API an expression refers to. */
  originOf(e: ts.Expression): Origin | undefined {
    const v = this.evaluate(e);
    return v && v.k === 'org' ? v.o : undefined;
  }

  /** Every API a callee chosen at run time may be (`f ? a : b`, `table[x]`). */
  candidateOrigins(e: ts.Expression, depth = 0): Origin[] {
    if (depth > 6 || !this.spend(1)) return [];
    const x = unwrap(e);
    const v = this.evaluate(x);
    if (v?.k === 'org') return [v.o];
    const next = (y: ts.Expression): Origin[] => this.candidateOrigins(y, depth + 1);
    if (ts.isConditionalExpression(x)) return [...next(x.whenTrue), ...next(x.whenFalse)];
    if (ts.isBinaryExpression(x)) {
      const k = x.operatorToken.kind;
      const either = k === ts.SyntaxKind.BarBarToken || k === ts.SyntaxKind.QuestionQuestionToken || k === ts.SyntaxKind.AmpersandAmpersandToken;
      return either ? [...next(x.left), ...next(x.right)] : [];
    }
    if (ts.isPropertyAccessExpression(x)) return next(x.expression).flatMap((o) => extend(o, x.name.text) ?? []);
    if (!ts.isElementAccessExpression(x)) return [];
    const keys = this.candidateKeys(x.argumentExpression);
    if (keys) return next(x.expression).flatMap((o) => keys.flatMap((k) => extend(o, k) ?? []));
    // table[x](...): any value of a constant object or array.
    const base = this.evaluate(x.expression);
    if (base?.k === 'arr') return base.items.slice(0, MAX_ARGS).flatMap((i) => (i ? next(i) : []));
    if (base?.k !== 'obj') return [];
    return base.layers.flatMap((l) =>
      l.properties.slice(0, MAX_ARGS).flatMap((p) => (ts.isPropertyAssignment(p) ? next(p.initializer) : ts.isShorthandPropertyAssignment(p) ? next(p.name) : [])),
    );
  }

  private candidateKeys(e: ts.Expression): string[] | undefined {
    const x = unwrap(e);
    if (!ts.isConditionalExpression(x)) return undefined;
    const keys = [this.str(x.whenTrue), this.str(x.whenFalse)].filter((k) => k !== undefined);
    return keys.length > 0 ? keys : undefined;
  }

  evaluate(e: ts.Expression): Val | undefined {
    if (this.evalCache.has(e)) return this.evalCache.get(e);
    if (this.depth > MAX_DEPTH || this.steps >= MAX_EVAL_STEPS || this.active.has(e)) {
      this.cutoffs++;
      return undefined;
    }
    this.steps++;
    this.depth++;
    this.active.add(e);
    const before = this.cutoffs;
    try {
      const v = this.evaluateInner(e);
      if (this.cutoffs === before) this.evalCache.set(e, v);
      return v;
    } finally {
      this.depth--;
      this.active.delete(e);
    }
  }

  private evaluateInner(expr: ts.Expression): Val | undefined {
    const e = unwrap(expr);
    switch (e.kind) {
      case ts.SyntaxKind.StringLiteral:
      case ts.SyntaxKind.NoSubstitutionTemplateLiteral:
        return { k: 'str', v: (e as ts.StringLiteral).text };
      case ts.SyntaxKind.NumericLiteral:
        return { k: 'num', v: Number((e as ts.NumericLiteral).text) };
      case ts.SyntaxKind.TrueKeyword:
        return { k: 'bool', v: true };
      case ts.SyntaxKind.FalseKeyword:
        return { k: 'bool', v: false };
      case ts.SyntaxKind.NullKeyword:
        return { k: 'null' };
      case ts.SyntaxKind.ThisKeyword:
        return this.thisValue(e);
    }
    if (ts.isIdentifier(e)) return this.evaluateIdentifier(e);
    if (ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e)) return this.evaluateMember(e);
    if (ts.isCallExpression(e)) return this.evaluateCall(e);
    if (ts.isObjectLiteralExpression(e)) return { k: 'obj', layers: [e], made: [e] };
    if (ts.isArrayLiteralExpression(e)) {
      const items = this.expand(e.elements);
      return items && { k: 'arr', items, made: e };
    }
    if (ts.isArrowFunction(e) || ts.isFunctionExpression(e)) return { k: 'func', node: e };
    if (ts.isClassExpression(e)) return { k: 'cls', node: e };
    if (ts.isTemplateExpression(e)) {
      let s = e.head.text;
      for (const span of e.templateSpans) {
        const v = this.evaluate(span.expression);
        if (!v || (v.k !== 'str' && v.k !== 'num')) return undefined;
        s += String(v.v) + span.literal.text;
        if (s.length > MAX_STRING_LENGTH) return undefined;
      }
      return strVal(s);
    }
    if (ts.isPrefixUnaryExpression(e)) {
      const v = e.operator === ts.SyntaxKind.MinusToken || e.operator === ts.SyntaxKind.PlusToken ? this.evaluate(e.operand) : undefined;
      if (v?.k !== 'num' && v?.k !== 'str') return undefined;
      const n = e.operator === ts.SyntaxKind.MinusToken ? -Number(v.v) : Number(v.v);
      return Number.isNaN(n) ? undefined : { k: 'num', v: n };
    }
    if (ts.isVoidExpression(e)) return UNDEF;
    if (ts.isBinaryExpression(e)) return this.evaluateBinary(e);
    if (ts.isConditionalExpression(e)) {
      // Values are never folded (CONVENTIONS section 7); the same API reached in two ways is one API.
      return this.eitherOrigin(this.evaluate(e.whenTrue), this.evaluate(e.whenFalse));
    }
    if (ts.isAwaitExpression(e)) {
      const awaited = this.awaitedValue(unwrap(e.expression));
      if (awaited) return awaited;
      // await import('x'); other promises carry no value here.
      const v = this.evaluate(e.expression);
      return v && (v.k === 'org' || v.k === 'mod' || v.k === 'obj' || v.k === 'cls') && ts.isCallExpression(unwrap(e.expression)) ? v : undefined;
    }
    if (ts.isNewExpression(e)) {
      const material = bytesOfNew(this, e);
      if (material) return material;
      if (this.isGlobal(unwrap(e.expression), 'Map') && e.arguments?.length === 1) {
        const entries = this.evaluate(e.arguments[0]!);
        return entries?.k === 'arr' ? { k: 'map', entries, made: e } : undefined;
      }
      const c = this.evaluate(e.expression);
      if (c?.k === 'org') return org(newResult(c.o));
      return c?.k === 'cls' ? { k: 'inst', node: c.node } : undefined;
    }
    return undefined;
  }

  private eitherOrigin(a: Val | undefined, b: Val | undefined): Val | undefined {
    // window.msCrypto and the like are no tracked API.
    if (a?.k === 'org' && a.o.mod === 'globalThis') a = undefined;
    if (b?.k === 'org' && b.o.mod === 'globalThis') b = undefined;
    if (a?.k !== 'org') return b?.k === 'org' ? b : undefined;
    if (b?.k !== 'org' || sameOrigin(a.o, b.o)) return a;
    // isBrowser ? window.crypto : require('crypto') - both offer the WebCrypto API.
    const web = (o: Origin): boolean => o.path.length === 0 && (o.mod === 'webcrypto' || NODE_CRYPTO_COMPATIBLE.has(o.mod));
    return web(a.o) && web(b.o) ? { k: 'org', o: { mod: 'webcrypto', path: [] } } : undefined;
  }

  private evaluateBinary(e: ts.BinaryExpression): Val | undefined {
    switch (e.operatorToken.kind) {
      case ts.SyntaxKind.PlusToken:
      case ts.SyntaxKind.MinusToken:
      case ts.SyntaxKind.AsteriskToken:
      case ts.SyntaxKind.SlashToken:
      case ts.SyntaxKind.AsteriskAsteriskToken:
      case ts.SyntaxKind.LessThanLessThanToken: {
        // Short-circuit: an unknown left operand makes the whole expression unknown.
        const l = this.evaluate(e.left);
        if (!l) return undefined;
        const r = this.evaluate(e.right);
        if (!r) return undefined;
        const op = e.operatorToken.kind;
        if (op === ts.SyntaxKind.PlusToken && (l.k === 'str' || r.k === 'str')) {
          return (l.k === 'str' || l.k === 'num') && (r.k === 'str' || r.k === 'num') ? strVal(String(l.v) + String(r.v)) : undefined;
        }
        if (l.k !== 'num' || r.k !== 'num') return undefined;
        const n =
          op === ts.SyntaxKind.PlusToken ? l.v + r.v
          : op === ts.SyntaxKind.MinusToken ? l.v - r.v
          : op === ts.SyntaxKind.AsteriskToken ? l.v * r.v
          : op === ts.SyntaxKind.SlashToken ? l.v / r.v
          : op === ts.SyntaxKind.AsteriskAsteriskToken ? l.v ** r.v
          : l.v << r.v;
        return { k: 'num', v: n };
      }
      case ts.SyntaxKind.CommaToken:
        return this.evaluate(e.right); // (0, crypto_1.createHash)('sha256')
      case ts.SyntaxKind.EqualsToken:
        return this.evaluate(e.right);
      case ts.SyntaxKind.AmpersandAmpersandToken: {
        // typeof crypto !== 'undefined' && crypto.subtle
        const r = this.evaluate(e.right);
        return r?.k === 'org' ? r : undefined;
      }
      case ts.SyntaxKind.BarBarToken:
      case ts.SyntaxKind.QuestionQuestionToken: {
        // A constant left operand decides; an unknown one (process.env.X || 'sha256') never does.
        const l = this.evaluate(e.left);
        const nullish = l !== undefined && (l.k === 'null' || l.k === 'undef');
        if (nullish) return this.evaluate(e.right);
        if (l && l.k !== 'org') {
          const falsy = (l.k === 'str' || l.k === 'num' || l.k === 'bool') && !l.v;
          return falsy && e.operatorToken.kind === ts.SyntaxKind.BarBarToken ? this.evaluate(e.right) : l;
        }
        return this.eitherOrigin(l, this.evaluate(e.right));
      }
    }
    return undefined;
  }

  private evaluateIdentifier(id: ts.Identifier): Val | undefined {
    const { decl, sym } = this.declarationOf(id);
    if (!decl || !sym || ts.isSourceFile(decl)) {
      if (id.text === 'undefined') return UNDEF;
      if (id.text === 'crypto') return org({ mod: 'webcrypto', path: [] });
      if (id.text === 'exports') return { k: 'mod', sf: id.getSourceFile() };
      if (GLOBAL_OBJECTS.has(id.text)) return org({ mod: 'globalThis', path: [] });
      return undefined;
    }
    return this.evaluateDeclaration(decl, sym);
  }

  private evaluateDeclaration(decl: ts.Declaration, sym: ts.Symbol): Val | undefined {
    const sf = decl.getSourceFile();
    if (ts.isImportSpecifier(decl) || ts.isImportClause(decl) || ts.isNamespaceImport(decl)) {
      let n: ts.Node = decl;
      while (!ts.isImportDeclaration(n)) {
        if (ts.isSourceFile(n) || ((ts.isImportClause(n) || ts.isImportSpecifier(n)) && n.isTypeOnly)) return undefined;
        n = n.parent;
      }
      if (!ts.isStringLiteral(n.moduleSpecifier)) return undefined;
      const name = ts.isNamespaceImport(decl) ? undefined : ts.isImportClause(decl) ? 'default' : (decl.propertyName ?? decl.name).text;
      return this.importedValue(sf, n.moduleSpecifier.text, name);
    }
    if (ts.isImportEqualsDeclaration(decl)) {
      const ref = decl.moduleReference;
      if (decl.isTypeOnly || !ts.isExternalModuleReference(ref) || !ts.isStringLiteral(ref.expression)) return undefined;
      return this.importedValue(sf, ref.expression.text, undefined);
    }
    if (ts.isVariableDeclaration(decl)) {
      if (!ts.isIdentifier(decl.name)) return undefined;
      if (decl.initializer && this.isStableBinding(decl, sym)) return this.evaluate(decl.initializer);
      return this.reassignedOrigin(decl, sym);
    }
    if (ts.isBindingElement(decl)) return this.isStableBinding(decl, sym) ? this.evaluateBinding(decl) : undefined;
    if (ts.isParameter(decl)) return this.isReassigned(sym) ? undefined : this.importedParameter(decl);
    if (ts.isEnumMember(decl)) {
      try {
        const v = this.checker.getConstantValue(decl);
        if (typeof v === 'string') return { k: 'str', v };
        if (typeof v === 'number') return { k: 'num', v };
      } catch {
        return undefined;
      }
      return undefined;
    }
    if (ts.isEnumDeclaration(decl) || ts.isModuleDeclaration(decl)) return { k: 'scope', sym };
    if (ts.isClassLike(decl)) return { k: 'cls', node: decl };
    if (ts.isFunctionDeclaration(decl)) return this.isReassigned(sym) ? undefined : { k: 'func', node: decl };
    return undefined;
  }

  /** A reassigned variable that can only hold one API: never used for constants (section 7). */
  private reassignedOrigin(decl: ts.VariableDeclaration, sym: ts.Symbol): Val | undefined {
    const values = this.assigned.get(sym);
    if (!values || values.length > MAX_ARGS) return undefined;
    const start = decl.initializer ? this.evaluate(decl.initializer) : UNDEF;
    // let crypto; try { crypto = require('node:crypto'); } catch {}
    if (start?.k === 'undef' || start?.k === 'null') {
      const v = values.length === 1 ? this.evaluate(values[0]!) : undefined;
      return v?.k === 'org' ? v : undefined;
    }
    // let jwt = new SignJWT(claims); jwt = jwt.setProtectedHeader(...); builder methods return `this`
    if (start?.k !== 'org' || start.o.path[1] !== '#new') return undefined;
    const ownChain = (e: ts.Expression): boolean => {
      for (let x = unwrap(e); ts.isCallExpression(x); ) {
        const callee = unwrap(x.expression);
        if (!ts.isPropertyAccessExpression(callee) || !callResult({ mod: start.o.mod, path: [...start.o.path, callee.name.text] })) return false;
        x = unwrap(callee.expression) as ts.CallExpression;
        if (ts.isIdentifier(x)) return this.declarationOf(x).sym === sym;
      }
      return false;
    };
    return values.every(ownChain) ? start : undefined;
  }

  /**
   * `source.then((lib) => ...)`: the parameter is what the source resolves to (CONVENTIONS
   * section 12.3). The source is import() or a call of a project function; a later `then`
   * of a chain and `x.ready` give nothing.
   */
  private importedParameter(p: ts.ParameterDeclaration): Val | undefined {
    const fn = p.parent;
    if ((!ts.isArrowFunction(fn) && !ts.isFunctionExpression(fn)) || fn.parameters[0] !== p || p.dotDotDotToken) return undefined;
    const call = fn.parent;
    if (!ts.isCallExpression(call) || call.arguments[0] !== fn || !ts.isPropertyAccessExpression(call.expression) || call.expression.name.text !== 'then') return undefined;
    const target = unwrap(call.expression.expression);
    if (!ts.isCallExpression(target)) return undefined;
    if (target.expression.kind === ts.SyntaxKind.ImportKeyword) return this.evaluate(target);
    const f = this.evaluate(unwrap(target.expression));
    return f?.k === 'func' ? this.returnedBinding(f.node, true) : undefined;
  }

  /** Value selected by a destructuring pattern, from the outermost level inwards. */
  private evaluateBinding(decl: ts.BindingElement): Val | undefined {
    const pattern = decl.parent;
    const holder = pattern.parent;
    let base: Val | undefined;
    if (ts.isBindingElement(holder)) {
      if (!this.spend(1)) return undefined;
      base = this.evaluateBinding(holder);
    } else if (ts.isVariableDeclaration(holder)) base = holder.initializer && this.evaluate(holder.initializer);
    else base = this.importedParameter(holder);
    if (!base) return undefined;
    if (ts.isArrayBindingPattern(pattern)) {
      const at = pattern.elements.indexOf(decl);
      const items = base.k === 'arr' && !decl.dotDotDotToken ? this.items(base) : undefined;
      if (!items) return undefined;
      const el = items[at];
      return el ? this.evaluate(el) : decl.initializer ? this.evaluate(decl.initializer) : UNDEF;
    }
    if (decl.dotDotDotToken) {
      if (base.k !== 'obj' || base.omit) return undefined;
      const omit = new Set<string>();
      for (const el of pattern.elements) {
        if (el === decl) continue;
        const k = this.bindingKey(el);
        if (k === undefined) return undefined;
        omit.add(k);
      }
      return { ...base, omit };
    }
    const key = this.bindingKey(decl);
    if (key === undefined) return undefined;
    const v = this.member(base, key);
    return v?.k === 'undef' && decl.initializer ? this.evaluate(decl.initializer) : v;
  }

  private bindingKey(el: ts.BindingElement): string | undefined {
    const name = el.propertyName ?? el.name;
    if (ts.isComputedPropertyName(name)) return this.computedKey(name) ?? undefined;
    return propName(name);
  }

  // ---- member access ---------------------------------------------------------------------------

  /** Constant key of a property or element access. */
  accessKey(e: ts.PropertyAccessExpression | ts.ElementAccessExpression, shared = false): string | undefined {
    if (ts.isPropertyAccessExpression(e)) return e.name.text;
    const k = shared ? this.evaluateShared(e.argumentExpression) : this.evaluate(e.argumentExpression);
    return k && (k.k === 'str' || k.k === 'num') ? String(k.v) : undefined;
  }

  private evaluateMember(e: ts.PropertyAccessExpression | ts.ElementAccessExpression): Val | undefined {
    const target = unwrap(e.expression);
    if (ts.isIdentifier(target) && target.text === 'module' && ts.isPropertyAccessExpression(e) && e.name.text === 'exports') {
      const { decl } = this.declarationOf(target);
      if (!decl || ts.isSourceFile(decl)) return { k: 'mod', sf: e.getSourceFile() };
    }
    const base = this.evaluate(e.expression);
    if (base) {
      const key = this.accessKey(e);
      return key === undefined ? undefined : this.member(base, key);
    }
    // A receiver whose class is known from its type (parameter, injected field).
    if (!ts.isPropertyAccessExpression(e) || !this.readonlyFields.has(e.name.text)) return undefined;
    const decl = this.symbolOf(e.name)?.valueDeclaration;
    if (decl && ts.isPropertyDeclaration(decl) && ts.isClassLike(decl.parent) && hasModifier(decl, ts.SyntaxKind.ReadonlyKeyword)) {
      return this.classMember(decl.parent, e.name.text, hasModifier(decl, ts.SyntaxKind.StaticKeyword));
    }
    return undefined;
  }

  private member(base: Val, key: string): Val | undefined {
    switch (base.k) {
      case 'org':
        return org(extend(base.o, key));
      case 'bag': {
        const v = base.obj.k === 'obj' ? this.getProp(base.obj, key) : undefined;
        const value = v?.present ? v.value : undefined;
        if (value?.k === 'obj') return { k: 'bag', obj: value };
        return value?.k === 'org' || value?.k === 'bag' ? value : undefined;
      }
      case 'obj': {
        const r = this.getProp(base, key);
        return r.present ? r.value : UNDEF;
      }
      case 'arr': {
        const items = this.items(base);
        if (!items) return undefined;
        if (key === 'length') return { k: 'num', v: items.length };
        const i = Number(key);
        if (!Number.isInteger(i) || i < 0) return undefined;
        const el = items[i];
        return el ? this.evaluate(el) : UNDEF;
      }
      case 'mod':
        return this.moduleMember(base.sf, key);
      case 'inst':
        if (key === 'constructor') return { k: 'cls', node: base.node };
        return this.classMember(base.node, key, false);
      case 'cls':
        return this.classMember(base.node, key, true);
      case 'scope': {
        const sym = base.sym.exports?.get(ts.escapeLeadingUnderscores(key));
        const decl = sym?.valueDeclaration ?? sym?.declarations?.[0];
        return decl && sym && !isAmbient(decl) ? this.evaluateDeclaration(decl, sym) : undefined;
      }
    }
    return undefined;
  }

  private literalIndex(node: ts.ObjectLiteralExpression): LiteralIndex {
    let ix = this.literalCache.get(node);
    if (ix) return ix;
    ix = { last: new Map(), barriers: [], hasProto: false };
    node.properties.forEach((prop, at) => {
      const name = ts.isSpreadAssignment(prop) || ts.isComputedPropertyName(prop.name) ? undefined : propName(prop.name);
      if (name === undefined) ix.barriers.push({ prop, at });
      else if (name === '__proto__') ix.hasProto = true;
      else ix.last.set(name, { prop, at });
    });
    this.literalCache.set(node, ix);
    return ix;
  }

  private valueOfProperty(prop: ts.ObjectLiteralElementLike): Val | undefined {
    if (ts.isPropertyAssignment(prop)) return this.evaluate(prop.initializer);
    if (ts.isShorthandPropertyAssignment(prop)) return this.evaluate(prop.name);
    if (ts.isMethodDeclaration(prop)) return { k: 'func', node: prop };
    if (ts.isGetAccessorDeclaration(prop)) {
      const r = singleReturn(prop);
      return r && this.evaluate(r);
    }
    return undefined;
  }

  private propOfLiteral(node: ts.ObjectLiteralExpression, key: string): PropResult {
    const ix = this.literalIndex(node);
    const own = ix.last.get(key);
    for (let i = ix.barriers.length - 1; i >= 0; i--) {
      const b = ix.barriers[i]!;
      if (own && b.at < own.at) break;
      if (!this.spend(1)) return UNKNOWN;
      if (!ts.isSpreadAssignment(b.prop)) {
        const name = this.computedKey(b.prop.name as ts.ComputedPropertyName);
        if (name === null) return UNKNOWN;
        if (name === key) return { present: true, value: this.valueOfProperty(b.prop) };
        continue;
      }
      const v = this.evaluate(b.prop.expression);
      if (!v || (v.k !== 'obj' && v.k !== 'undef' && v.k !== 'null' && v.k !== 'bool')) return UNKNOWN;
      if (v.k !== 'obj') continue;
      const r = this.getProp(v, key);
      if (r.present) return r;
    }
    if (own) return { present: true, value: this.valueOfProperty(own.prop) };
    return ix.hasProto ? UNKNOWN : { present: false };
  }

  /** Looks up a property of a constant object. An unknown spread makes absence unknown. */
  getProp(obj: Val | undefined, key: string): PropResult {
    if (!obj || obj.k !== 'obj') return UNKNOWN;
    if (obj.omit?.has(key)) return { present: false };
    if (!this.spend(1)) return UNKNOWN;
    if (this.depth > MAX_DEPTH) {
      this.cutoffs++;
      return UNKNOWN;
    }
    this.depth++;
    try {
      for (const m of obj.made) if (this.effects.mayChange(m, key)) return UNKNOWN;
      for (let i = obj.layers.length - 1; i >= 0; i--) {
        const node = obj.layers[i]!;
        if (!obj.made.includes(node) && this.effects.mayChange(node, key)) return UNKNOWN;
        const r = this.propOfLiteral(node, key);
        if (r.present) return r;
      }
      return { present: false };
    } finally {
      this.depth--;
    }
  }

  private computedKey(n: ts.ComputedPropertyName): string | null {
    const v = this.evaluate(n.expression);
    if (v && (v.k === 'str' || v.k === 'num')) return String(v.v);
    return null;
  }

  // ---- arrays and argument lists -------------------------------------------------------------------

  /** Elements of a constant array, unless the array may have been changed. */
  items(v: Val | undefined): readonly (ts.Expression | undefined)[] | undefined {
    if (!v || v.k !== 'arr' || this.effects.mayChange(v.made, undefined)) return undefined;
    return v.items;
  }

  /** Expands spreads of constant arrays; undefined if a spread is unknown. */
  private expand(elements: readonly ts.Expression[]): (ts.Expression | undefined)[] | undefined {
    const out: (ts.Expression | undefined)[] = [];
    for (const el of elements) {
      if (ts.isSpreadElement(el)) {
        const items = this.items(this.evaluate(el.expression));
        if (!items) return undefined;
        for (const x of items) {
          out.push(x);
          if (out.length > MAX_ARRAY_ITEMS) return undefined;
        }
      } else out.push(ts.isOmittedExpression(el) ? undefined : el);
      if (out.length > MAX_ARRAY_ITEMS) return undefined;
    }
    return out;
  }

  /**
   * Positional arguments of a call. A spread of a constant array is expanded. From an
   * unknown spread on, every position holds that SpreadElement: an expression that is
   * present but has no value, so no rule can mistake it for a missing argument.
   */
  argumentsOf(args: readonly ts.Expression[] | undefined): readonly ts.Expression[] {
    if (!args || !args.some(ts.isSpreadElement)) return args ?? [];
    const out: ts.Expression[] = [];
    for (const a of args) {
      if (!ts.isSpreadElement(a)) {
        out.push(a);
        continue;
      }
      const items = this.items(this.evaluate(a.expression));
      if (items && items.length <= MAX_ARGS && items.every((x) => x !== undefined)) out.push(...(items as ts.Expression[]));
      else {
        while (out.length < MAX_ARGS) out.push(a);
        break;
      }
    }
    return out;
  }

  // ---- classes ----------------------------------------------------------------------------------------

  /** Value of `this`: an instance, a class (static code) or the object literal of a method. */
  private thisValue(node: ts.Node): Val | undefined {
    const c = thisContainer(node);
    if (!c) return undefined;
    if (ts.isObjectLiteralExpression(c.node)) return { k: 'obj', layers: [c.node], made: [c.node] };
    return { k: c.isStatic ? 'cls' : 'inst', node: c.node };
  }

  private baseClass(c: ts.ClassLikeDeclaration): ts.ClassLikeDeclaration | undefined {
    const h = c.heritageClauses?.find((x) => x.token === ts.SyntaxKind.ExtendsKeyword)?.types[0];
    const v = h && this.evaluate(h.expression);
    return v?.k === 'cls' ? v.node : undefined;
  }

  private subclassesOf(c: ts.ClassLikeDeclaration): ts.ClassLikeDeclaration[] {
    if (!this.subclasses) {
      this.subclasses = new Map();
      for (const d of this.derivedClasses) {
        const b = this.baseClass(d);
        if (!b) continue;
        const list = this.subclasses.get(b);
        if (list) list.push(d);
        else this.subclasses.set(b, [d]);
      }
    }
    return this.subclasses.get(c) ?? [];
  }

  private ownMember(c: ts.ClassLikeDeclaration, key: string, isStatic: boolean): ts.ClassElement | undefined {
    return c.members.find((m) => m.name !== undefined && propName(m.name as ts.PropertyName) === key && hasModifier(m, ts.SyntaxKind.StaticKeyword) === isStatic);
  }

  /** A subclass declares or writes the member: `this.x` in the base class is not certain. */
  private overridden(c: ts.ClassLikeDeclaration, key: string, isStatic: boolean, hops = 0): boolean {
    if (hops > 10 || !this.spend(1)) return true;
    return this.subclassesOf(c).some(
      (d) => this.ownMember(d, key, isStatic) !== undefined || this.effects.writesToThis(d, key).length > 0 || this.overridden(d, key, isStatic, hops + 1),
    );
  }

  private classMember(start: ts.ClassLikeDeclaration, key: string, isStatic: boolean): Val | undefined {
    let c: ts.ClassLikeDeclaration | undefined = start;
    for (let hops = 0; c && hops < 10; hops++, c = this.baseClass(c)) {
      if (!this.spend(1 + Math.ceil(c.members.length / 16))) return undefined;
      const decl = this.ownMember(c, key, isStatic);
      if (decl && ts.isMethodDeclaration(decl)) return this.overridden(c, key, isStatic) ? undefined : { k: 'func', node: decl };
      const writes = this.effects.writesToThis(c, key);
      if (!decl && writes.length === 0) continue;
      if (this.overridden(c, key, isStatic)) return undefined;
      if (decl && ts.isGetAccessorDeclaration(decl)) {
        const r = singleReturn(decl);
        return r && this.evaluate(r);
      }
      if (decl && !ts.isPropertyDeclaration(decl)) return undefined;
      const closed = decl !== undefined && (ts.isPrivateIdentifier(decl.name!) || hasModifier(decl, ts.SyntaxKind.PrivateKeyword) || hasModifier(decl, ts.SyntaxKind.ReadonlyKeyword));
      if (!closed && this.writtenNames.has(key)) return undefined;
      if (decl?.initializer) return writes.length === 0 ? this.evaluate(decl.initializer) : undefined;
      // No initializer: one unconditional `this.x = value` in the constructor.
      const value = writes.length === 1 ? constructorAssignment(writes[0]!, c) : undefined;
      return value && this.evaluate(value);
    }
    return undefined;
  }

  // ---- calls --------------------------------------------------------------------------------------------

  /** True if `e` is the undeclared global `name`. */
  isGlobal(e: ts.Expression, name: string): boolean {
    return ts.isIdentifier(e) && e.text === name && !this.declarationOf(e).decl;
  }

  private evaluateCall(e: ts.CallExpression): Val | undefined {
    const spec = this.requireSpecifier(e);
    if (spec !== undefined) return this.importedValue(e.getSourceFile(), spec, undefined);
    const callee = unwrap(e.expression);
    const arg0 = e.arguments[0];
    if (ts.isIdentifier(callee) || ts.isPropertyAccessExpression(callee)) {
      // var crypto_1 = __importDefault(require("crypto"))
      const name = ts.isIdentifier(callee) ? callee.text : callee.name.text;
      if (INTEROP_HELPERS.has(name) && arg0) return this.evaluate(arg0);
    }
    const material = bytesOfCall(this, e);
    if (material) return material;
    if (ts.isPropertyAccessExpression(callee)) {
      if (this.isGlobal(unwrap(callee.expression), 'Object')) return this.evaluateObjectCall(callee.name.text, e);
      const folded = this.foldMethod(callee, e.arguments) ?? this.lookupMethod(callee, e.arguments);
      if (folded) return folded;
    } else if (ts.isIdentifier(callee) && arg0 && (callee.text === 'String' || callee.text === 'Number' || callee.text === 'parseInt') && this.isGlobal(callee, callee.text)) {
      const v = this.evaluate(arg0);
      if (!v || (v.k !== 'str' && v.k !== 'num')) return undefined;
      if (callee.text === 'String') return strVal(String(v.v));
      const radix = e.arguments[1] ? this.num(e.arguments[1]) : 10;
      const n = callee.text === 'Number' ? Number(v.v) : radix === 10 ? parseInt(String(v.v), 10) : NaN;
      return Number.isNaN(n) ? undefined : { k: 'num', v: n };
    }
    const f = this.evaluate(callee);
    if (f?.k === 'func') return this.returnedBinding(f.node, false);
    if (f?.k !== 'org') return undefined;
    if (isPromisify(f.o)) {
      const target = arg0 && this.evaluate(arg0);
      return target?.k === 'org' ? target : undefined;
    }
    // crypto.subtle.digest.bind(crypto.subtle)
    if (f.o.path.at(-1) === 'bind') return e.arguments.length <= 1 ? org({ mod: f.o.mod, path: f.o.path.slice(0, -1) }) : undefined;
    return org(callResult(f.o));
  }

  // ---- libraries returned by project functions (CONVENTIONS section 11.2) ------------------

  private awaitedValue(call: ts.Expression): Val | undefined {
    if (!ts.isCallExpression(call)) return undefined;
    const key = subtleKey(this, call);
    if (key) return key;
    const f = this.evaluate(unwrap(call.expression));
    return f?.k === 'func' ? this.returnedBinding(f.node, true) : undefined;
  }

  /**
   * The library a call of `fn` certainly returns: every path through the body must give the
   * same binding. Constants are never taken from a return value.
   */
  private returnedBinding(fn: ts.FunctionLikeDeclaration, awaited: boolean): Val | undefined {
    const async = hasModifier(fn, ts.SyntaxKind.AsyncKeyword);
    if ((async && !awaited) || fn.asteriskToken || !fn.body) return undefined;
    const cache = awaited ? this.awaitedReturns : this.returns;
    if (cache.has(fn)) return cache.get(fn);
    if (this.activeReturns.has(fn) || this.activeReturns.size > MAX_DEPTH || !this.spend(1)) {
      this.cutoffs++;
      return undefined;
    }
    this.activeReturns.add(fn);
    const before = this.cutoffs;
    try {
      let result: Val | undefined;
      const exprs = returnedExpressions(fn.body);
      for (const x of exprs ?? []) {
        const v = this.bindingValue(x, awaited, 0);
        if (!v || (result && !sameBinding(result, v))) {
          result = undefined;
          break;
        }
        result = v;
      }
      if (this.cutoffs === before) cache.set(fn, result);
      return result;
    } finally {
      this.activeReturns.delete(fn);
    }
  }

  /** Like evaluate(), but every alternative of an expression must give the same binding. */
  private bindingValue(expr: ts.Expression, async: boolean, hops: number): Val | undefined {
    if (hops > MAX_DEPTH || !this.spend(1)) return undefined;
    const x = unwrap(expr);
    const next = (y: ts.Expression): Val | undefined => this.bindingValue(y, async, hops + 1);
    const both = (a: ts.Expression, b: ts.Expression): Val | undefined => {
      const l = next(a);
      const r = l && next(b);
      return l && r && sameBinding(l, r) ? l : undefined;
    };
    if (ts.isAwaitExpression(x)) return this.bindingValue(x.expression, true, hops + 1);
    if (ts.isConditionalExpression(x)) return both(x.whenTrue, x.whenFalse);
    if (ts.isBinaryExpression(x)) {
      switch (x.operatorToken.kind) {
        case ts.SyntaxKind.EqualsToken:
        case ts.SyntaxKind.CommaToken:
          return next(x.right);
        case ts.SyntaxKind.BarBarToken:
        case ts.SyntaxKind.QuestionQuestionToken:
        case ts.SyntaxKind.AmpersandAmpersandToken:
          return both(x.left, x.right);
      }
      return undefined;
    }
    if (ts.isIdentifier(x)) {
      const { decl, sym } = this.declarationOf(x);
      if (decl && sym && ts.isVariableDeclaration(decl) && ts.isIdentifier(decl.name)) {
        if (this.isStableBinding(decl, sym)) return decl.initializer && next(decl.initializer);
        // A cache: empty at first, assigned exactly once.
        const values = this.assigned.get(sym);
        const start = decl.initializer && unwrap(decl.initializer);
        const empty = !start || start.kind === ts.SyntaxKind.NullKeyword || (ts.isIdentifier(start) && start.text === 'undefined');
        return empty && values?.length === 1 ? next(values[0]!) : undefined;
      }
    }
    if (async && ts.isCallExpression(x)) {
      const promised = this.promisedValue(x, hops);
      if (promised !== null) return promised;
    }
    if (ts.isCallExpression(x) && this.requireSpecifier(x) === undefined) {
      const f = this.evaluate(unwrap(x.expression));
      if (f?.k === 'func') return this.returnedBinding(f.node, async);
    }
    const v = this.evaluate(x);
    if (v?.k === 'org') return v.o.mod !== 'globalThis' && !v.o.path.some((s) => s.startsWith('#')) ? v : undefined;
    if (v?.k === 'obj') return { k: 'bag', obj: v };
    return v?.k === 'bag' ? v : undefined;
  }

  /** `Promise.resolve(lib)` and `source.then(cb)` in a promise; null for any other call. */
  private promisedValue(x: ts.CallExpression, hops: number): Val | undefined | null {
    const callee = unwrap(x.expression);
    if (!ts.isPropertyAccessExpression(callee)) return null;
    if (callee.name.text === 'resolve' && this.isGlobal(unwrap(callee.expression), 'Promise')) {
      return x.arguments[0] && this.bindingValue(x.arguments[0], true, hops + 1);
    }
    const cb = x.arguments[0] && unwrap(x.arguments[0]);
    if (callee.name.text !== 'then' || !cb || (!ts.isArrowFunction(cb) && !ts.isFunctionExpression(cb))) return null;
    let result: Val | undefined;
    for (const r of returnedExpressions(cb.body) ?? []) {
      const v = this.bindingValue(r, true, hops + 1);
      if (!v || (result && !sameBinding(result, v))) return undefined;
      result = v;
    }
    return result;
  }

  private evaluateObjectCall(method: string, e: ts.CallExpression): Val | undefined {
    const args = e.arguments;
    if (args.some(ts.isSpreadElement)) return undefined;
    if (IDENTITY_OBJECT_METHODS.has(method)) return args[0] && this.evaluate(args[0]);
    if (method === 'create') {
      const proto = args.length === 1 ? this.evaluate(args[0]!) : undefined;
      return proto?.k === 'null' ? { k: 'obj', layers: [], made: [e] } : undefined;
    }
    if (method === 'assign') {
      const layers: ts.ObjectLiteralExpression[] = [];
      for (const a of args) {
        const v = this.evaluate(a);
        if (!v || v.k !== 'obj' || v.omit) return undefined;
        layers.push(...v.layers);
        if (layers.length > MAX_ARGS) return undefined;
      }
      // The call writes to its first argument by itself; later writes are seen at the call.
      return args.length > 0 ? { k: 'obj', layers, made: [e] } : undefined;
    }
    if (method === 'values') {
      const v = args[0] && this.evaluate(args[0]);
      if (!v || v.k !== 'obj' || v.omit || v.layers.length !== 1) return undefined;
      const node = v.layers[0]!;
      const ix = this.literalIndex(node);
      if (ix.barriers.length > 0 || ix.hasProto || ix.last.size > MAX_ARRAY_ITEMS || this.effects.mayChange(node, undefined)) return undefined;
      const items: ts.Expression[] = [];
      for (const { prop } of ix.last.values()) {
        if (ts.isPropertyAssignment(prop)) items.push(prop.initializer);
        else if (ts.isShorthandPropertyAssignment(prop)) items.push(prop.name);
        else return undefined;
        if (!primitive(this.evaluate(items.at(-1)!))) return undefined;
      }
      return { k: 'arr', items, made: e };
    }
    return undefined;
  }

  /** `map.get('key')` and `array.at(0)` on constant collections. */
  private lookupMethod(callee: ts.PropertyAccessExpression, args: readonly ts.Expression[]): Val | undefined {
    const name = callee.name.text;
    if ((name !== 'get' && name !== 'at') || args.length !== 1) return undefined;
    const base = this.evaluate(callee.expression);
    if (name === 'at') {
      const items = this.items(base);
      const at = items && this.num(args[0]);
      const el = at === undefined || !Number.isInteger(at) ? undefined : items!.at(at);
      return primitive(el && this.evaluate(el));
    }
    if (base?.k !== 'map' || this.effects.mayChange(base.made, undefined)) return undefined;
    const key = this.evaluate(args[0]!);
    const entries = this.items(base.entries);
    if (!entries || (key?.k !== 'str' && key?.k !== 'num')) return undefined;
    let found: ts.Expression | undefined;
    for (const entry of entries) {
      const pair = entry && this.items(this.evaluate(entry));
      const k = pair?.[0] && this.evaluate(pair[0]);
      if (!k || (k.k !== 'str' && k.k !== 'num')) return undefined; // an unknown key may be the one
      if (k.k === key.k && k.v === key.v) found = pair![1];
    }
    return primitive(found && this.evaluate(found));
  }

  /** Pure string and array methods on constants. */
  private foldMethod(callee: ts.PropertyAccessExpression, args: readonly ts.Expression[]): Val | undefined {
    const name = callee.name.text;
    const isText = STRING_METHODS.has(name);
    if (!isText && name !== 'join') return undefined;
    const base = this.evaluate(callee.expression);
    if (!base || args.length > 4) return undefined;
    if (name === 'join') {
      const items = this.items(base);
      const sep = args.length === 0 ? ',' : this.str(args[0]);
      if (!items || sep === undefined) return undefined;
      const parts: string[] = [];
      for (const x of items) {
        const v = x && this.evaluate(x);
        if (!v || (v.k !== 'str' && v.k !== 'num')) return undefined;
        parts.push(String(v.v));
        if (parts.length > MAX_STRING_LENGTH) return undefined;
      }
      return strVal(parts.join(sep));
    }
    if (base.k === 'num') return name === 'toString' && args.length === 0 ? strVal(String(base.v)) : undefined;
    if (base.k !== 'str' || base.v.length > MAX_STRING_LENGTH) return undefined;
    const s = base.v;
    const values: (string | number)[] = [];
    for (const a of args) {
      const v = this.evaluate(a);
      if (!v || (v.k !== 'str' && v.k !== 'num') || String(v.v).length > MAX_STRING_LENGTH) return undefined;
      values.push(v.v);
    }
    const [a, b] = values;
    switch (name) {
      case 'toLowerCase':
        return strVal(s.toLowerCase());
      case 'toUpperCase':
        return strVal(s.toUpperCase());
      case 'trim':
        return strVal(s.trim());
      case 'toString':
      case 'valueOf':
        return strVal(s);
      case 'concat':
        return strVal(s + values.join(''));
      case 'replace':
      case 'replaceAll':
        if (typeof a !== 'string' || typeof b !== 'string') return undefined;
        return strVal(name === 'replace' ? s.replace(a, b) : s.replaceAll(a, b));
      case 'slice':
      case 'substring':
        if (typeof a !== 'number' || (b !== undefined && typeof b !== 'number')) return undefined;
        return strVal(name === 'slice' ? s.slice(a, b) : s.substring(a, b));
    }
    return undefined;
  }

  // ---- typed shortcuts -----------------------------------------------------------------------------------

  /** Evaluates to a string constant or undefined. */
  str(e: ts.Expression | undefined): string | undefined {
    if (!e) return undefined;
    const v = this.evaluate(e);
    return v && v.k === 'str' ? v.v : undefined;
  }

  num(e: ts.Expression | undefined): number | undefined {
    if (!e) return undefined;
    const v = this.evaluate(e);
    return v && v.k === 'num' ? v.v : undefined;
  }
}

const STRING_METHODS = new Set(['toLowerCase', 'toUpperCase', 'trim', 'toString', 'valueOf', 'concat', 'replace', 'replaceAll', 'slice', 'substring']);

/** The class or object literal `this` refers to at `node`. */
export function thisContainer(node: ts.Node): { node: ts.ClassLikeDeclaration | ts.ObjectLiteralExpression; isStatic: boolean } | undefined {
  let n = node.parent;
  let from: ts.Node = node;
  while (n && !ts.isSourceFile(n)) {
    if (ts.isClassLike(n)) {
      if (!ts.isClassElement(from)) return undefined; // extends clause, decorator
      return { node: n, isStatic: ts.isClassStaticBlockDeclaration(from) || hasModifier(from, ts.SyntaxKind.StaticKeyword) };
    }
    if (ts.isObjectLiteralExpression(n) && (ts.isMethodDeclaration(from) || ts.isAccessor(from))) return { node: n, isStatic: false };
    if (ts.isFunctionExpression(n)) {
      const p = n.parent;
      return ts.isPropertyAssignment(p) && p.initializer === n ? { node: p.parent, isStatic: false } : undefined;
    }
    if (ts.isFunctionDeclaration(n)) return undefined;
    from = n;
    n = n.parent;
  }
  return undefined;
}

/** Right-hand side of `this.x = value;` as a direct statement of the constructor of `c`. */
function constructorAssignment(write: Effect, c: ts.ClassLikeDeclaration): ts.Expression | undefined {
  const target = write.node;
  if (!ts.isPropertyAccessExpression(target) || target.expression.kind !== ts.SyntaxKind.ThisKeyword) return undefined;
  const assign = target.parent;
  if (!ts.isBinaryExpression(assign) || assign.left !== target || assign.operatorToken.kind !== ts.SyntaxKind.EqualsToken) return undefined;
  const body = assign.parent.parent;
  const direct = ts.isExpressionStatement(assign.parent) && ts.isBlock(body) && ts.isConstructorDeclaration(body.parent) && body.parent.parent === c;
  return direct ? assign.right : undefined;
}

// ---- property helpers ---------------------------------------------------------------------

/** Property value of a constant object; 'absent' when certainly not there. */
export function prop(an: Analyzer, obj: Val | undefined, key: string): Val | undefined | 'absent' {
  if (!obj || obj.k !== 'obj') return undefined;
  const r = an.getProp(obj, key);
  return r.present ? r.value : 'absent';
}

export function propStr(an: Analyzer, obj: Val | undefined, key: string): string | undefined {
  const v = prop(an, obj, key);
  return v !== 'absent' && v && v.k === 'str' ? v.v : undefined;
}

export function propNum(an: Analyzer, obj: Val | undefined, key: string): number | undefined {
  const v = prop(an, obj, key);
  return v !== 'absent' && v && v.k === 'num' ? v.v : undefined;
}
