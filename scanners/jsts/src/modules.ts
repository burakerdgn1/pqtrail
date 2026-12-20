// Exports of the scanned project's own files: ES modules and CommonJS. Only relative
// specifiers are resolved, and only to files that were collected for the scan.

import ts from 'typescript';

const EXTENSIONS = ['.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs'];
/** TypeScript sources are imported by the name of their compiled file. */
const COMPILED: [RegExp, string[]][] = [
  [/\.jsx?$/, ['.ts', '.tsx']],
  [/\.mjs$/, ['.mts']],
  [/\.cjs$/, ['.cts']],
];

export function isRelative(spec: string): boolean {
  return spec === '.' || spec === '..' || spec.startsWith('./') || spec.startsWith('../');
}

/** File a relative specifier names; `has` knows the collected files only. */
export function resolveRelative(fromFile: string, spec: string, has: (abs: string) => boolean): string | undefined {
  if (!isRelative(spec)) return undefined;
  const parts = fromFile.split('/').slice(0, -1);
  for (const s of spec.split('/')) {
    if (s === '..') parts.pop();
    else if (s !== '.' && s !== '') parts.push(s);
  }
  const base = parts.join('/');
  if (has(base)) return base;
  for (const [re, exts] of COMPILED) {
    if (re.test(base)) for (const e of exts) if (has(base.replace(re, e))) return base.replace(re, e);
  }
  for (const e of EXTENSIONS) if (has(base + e)) return base + e;
  for (const e of EXTENSIONS) if (has(`${base}/index${e}`)) return `${base}/index${e}`;
  return undefined;
}

export type ExportEntry =
  | { k: 'decl'; name: ts.Identifier }
  | { k: 'expr'; expr: ts.Expression }
  | { k: 'from'; spec: string; name: string }
  | { k: 'namespace'; spec: string };

export interface ModuleExports {
  es: Map<string, ExportEntry>;
  stars: string[];
  /** `module.exports = X` / `export = X`; undefined when there is none or more than one. */
  whole: ts.Expression | undefined;
  /** `exports.name = X` / `module.exports.name = X`, written once at the top level. */
  named: Map<string, ts.Expression>;
  /** The set of CommonJS exports is not certain (several or conditional writes). */
  uncertain: Set<string>;
}

/** `exports` / `module.exports` (syntactically), with the exported name if any. */
export function cjsExportTarget(e: ts.Expression): { name?: string } | undefined {
  const isExports = (x: ts.Expression): boolean =>
    (ts.isIdentifier(x) && x.text === 'exports') ||
    (ts.isPropertyAccessExpression(x) && x.name.text === 'exports' && ts.isIdentifier(x.expression) && x.expression.text === 'module');
  if (ts.isPropertyAccessExpression(e) && isExports(e)) return {};
  if (ts.isPropertyAccessExpression(e) && isExports(e.expression)) return { name: e.name.text };
  if (ts.isElementAccessExpression(e) && isExports(e.expression) && ts.isStringLiteral(e.argumentExpression)) return { name: e.argumentExpression.text };
  return undefined;
}

function bindingNames(name: ts.BindingName, out: ts.Identifier[]): void {
  if (ts.isIdentifier(name)) out.push(name);
  else for (const el of name.elements) if (ts.isBindingElement(el)) bindingNames(el.name, out);
}

const isVoid0 = (e: ts.Expression): boolean => ts.isVoidExpression(e) || (ts.isIdentifier(e) && e.text === 'undefined');

/** `cjsWrites`: every assignment in the file whose target is cjsExportTarget(). */
export function readExports(sf: ts.SourceFile, cjsWrites: readonly ts.BinaryExpression[]): ModuleExports {
  const m: ModuleExports = { es: new Map(), stars: [], whole: undefined, named: new Map(), uncertain: new Set() };
  for (const s of sf.statements) {
    const mods = ts.canHaveModifiers(s) ? (ts.getModifiers(s) ?? []) : [];
    const exported = mods.some((x) => x.kind === ts.SyntaxKind.ExportKeyword);
    const isDefault = mods.some((x) => x.kind === ts.SyntaxKind.DefaultKeyword);
    if (ts.isVariableStatement(s)) {
      if (!exported) continue;
      const names: ts.Identifier[] = [];
      for (const d of s.declarationList.declarations) bindingNames(d.name, names);
      for (const n of names) m.es.set(n.text, { k: 'decl', name: n });
    } else if (ts.isFunctionDeclaration(s) || ts.isClassDeclaration(s) || ts.isEnumDeclaration(s) || ts.isModuleDeclaration(s)) {
      if (exported && s.name && ts.isIdentifier(s.name)) m.es.set(isDefault ? 'default' : s.name.text, { k: 'decl', name: s.name });
    } else if (ts.isExportAssignment(s)) {
      if (s.isExportEquals) m.whole = s.expression;
      else m.es.set('default', { k: 'expr', expr: s.expression });
    } else if (ts.isExportDeclaration(s)) {
      if (s.isTypeOnly) continue;
      const spec = s.moduleSpecifier && ts.isStringLiteral(s.moduleSpecifier) ? s.moduleSpecifier.text : undefined;
      if (!s.exportClause) {
        if (spec !== undefined) m.stars.push(spec);
      } else if (ts.isNamespaceExport(s.exportClause)) {
        if (spec !== undefined) m.es.set(s.exportClause.name.text, { k: 'namespace', spec });
      } else {
        for (const el of s.exportClause.elements) {
          if (el.isTypeOnly) continue;
          const source = el.propertyName ?? el.name;
          if (spec !== undefined) m.es.set(el.name.text, { k: 'from', spec, name: source.text });
          else if (ts.isIdentifier(source)) m.es.set(el.name.text, { k: 'decl', name: source });
        }
      }
    }
  }
  const wholes: ts.Expression[] = [];
  for (const w of cjsWrites) {
    const t = cjsExportTarget(w.left as ts.Expression)!;
    let value = w.right;
    // exports = module.exports = X;  exports.a = exports.b = X;
    while (ts.isBinaryExpression(value) && value.operatorToken.kind === ts.SyntaxKind.EqualsToken) value = value.right;
    if (isVoid0(value)) continue;
    let top: ts.Node = w.parent;
    while (ts.isBinaryExpression(top)) top = top.parent;
    const direct = w.operatorToken.kind === ts.SyntaxKind.EqualsToken && ts.isExpressionStatement(top) && ts.isSourceFile(top.parent);
    if (t.name === undefined) wholes.push(value);
    else if (!direct || m.named.has(t.name)) m.uncertain.add(t.name);
    else m.named.set(t.name, value);
    if (t.name === undefined && !direct) wholes.push(value); // conditional: never certain
  }
  if (wholes.length === 1) m.whole = wholes[0];
  else if (wholes.length > 1) m.uncertain.add('*');
  return m;
}
