// Key provenance for one-shot sign/verify: which key type does a key argument have?
//
// A key is followed only through bindings declared in the function (or module body) that
// also contains the call, back to generateKeyPair(Sync) or to createPrivateKey /
// createPublicKey over such a key or over a constant JWK. Anything else (parameters,
// PEM input, keys from an outer scope, reassigned bindings, key pairs that were changed
// or handed to unknown code) is unknown:
// the result is undefined and the caller reports UNRESOLVED.

import ts from 'typescript';
import { MODP_BITS } from './algorithms.js';
import { propNum, propStr, unwrap, type Analyzer, type Val } from './analyzer.js';

export interface KeyType {
  /** Lower-case node:crypto key type ('ed25519', 'ec', 'rsa', ...). */
  type: string;
  curve?: string | undefined;
  bits?: number | undefined;
}

const MAX_HOPS = 16;
const KEY_MEMBERS = new Set(['privateKey', 'publicKey']);

/** The function, class initializer or module body whose statements contain `n`. */
function scopeOf(n: ts.Node): ts.Node {
  let p = n.parent;
  while (!ts.isSourceFile(p) && !ts.isFunctionLike(p) && !ts.isClassStaticBlockDeclaration(p) && !ts.isPropertyDeclaration(p) && !ts.isModuleBlock(p)) {
    p = p.parent;
  }
  return p;
}

function nodeCryptoFn(an: Analyzer, e: ts.Expression): string | undefined {
  const o = an.originOf(e);
  return o && o.mod === 'node:crypto' && o.path.length === 1 ? o.path[0] : undefined;
}

/** Prime size of the options of generateKeyPair('dh', ...). */
export function dhBits(an: Analyzer, opts: Val | undefined): number | undefined {
  const group = propStr(an, opts, 'group') ?? propStr(an, opts, 'groupName');
  return group !== undefined ? MODP_BITS[group.toLowerCase()] : propNum(an, opts, 'primeLength');
}

/** Key type fixed by the (type, options) arguments of generateKeyPair(Sync). */
export function generatedKeyType(an: Analyzer, args: readonly ts.Expression[]): KeyType | undefined {
  const type = an.str(args[0])?.toLowerCase();
  if (type === undefined) return undefined;
  const opts = args[1] ? an.evaluate(args[1]) : undefined;
  return { type, curve: propStr(an, opts, 'namedCurve'), bits: type === 'dh' ? dhBits(an, opts) : propNum(an, opts, 'modulusLength') };
}

/** Declaration of an identifier that holds one value and lives in `scope`. */
function localBinding(an: Analyzer, id: ts.Identifier, scope: ts.Node): ts.Declaration | undefined {
  const { decl, sym } = an.declarationOf(id);
  if (!decl || !sym || sym.declarations?.length !== 1 || scopeOf(decl) !== scope) return undefined;
  if (ts.isParameter(decl)) return an.isReassigned(sym) ? undefined : decl;
  if (!ts.isVariableDeclaration(decl) && !ts.isBindingElement(decl)) return undefined;
  return an.isStableBinding(decl, sym) ? decl : undefined;
}

/** Type of `member` of the { publicKey, privateKey } result of generateKeyPair(Sync). */
function pairType(an: Analyzer, expr: ts.Expression, member: string, scope: ts.Node, hops: number): KeyType | undefined {
  if (hops > MAX_HOPS || !KEY_MEMBERS.has(member)) return undefined;
  let e = unwrap(expr);
  // const { privateKey } = await promisify(generateKeyPair)('ed25519')
  const awaited = ts.isAwaitExpression(e);
  if (ts.isAwaitExpression(e)) e = unwrap(e.expression);
  if (ts.isCallExpression(e)) {
    if (nodeCryptoFn(an, e.expression) !== (awaited ? 'generateKeyPair' : 'generateKeyPairSync')) return undefined;
    return an.effects.mayChange(e, member) ? undefined : generatedKeyType(an, an.argumentsOf(e.arguments));
  }
  if (awaited || !ts.isIdentifier(e)) return undefined;
  const decl = localBinding(an, e, scope);
  if (!decl || !ts.isVariableDeclaration(decl) || !decl.initializer) return undefined;
  return pairType(an, decl.initializer, member, scope, hops + 1);
}

/** Key parameter of a generateKeyPair(type, [options], (err, publicKey, privateKey) => ...) callback. */
function callbackKeyType(an: Analyzer, param: ts.ParameterDeclaration): KeyType | undefined {
  if (param.initializer || param.dotDotDotToken) return undefined;
  const fn = param.parent;
  if (!ts.isArrowFunction(fn) && !ts.isFunctionExpression(fn)) return undefined;
  const index = fn.parameters.indexOf(param);
  const call = fn.parent;
  if ((index !== 1 && index !== 2) || !ts.isCallExpression(call) || call.arguments.at(-1) !== fn) return undefined;
  return nodeCryptoFn(an, call.expression) === 'generateKeyPair' ? generatedKeyType(an, an.argumentsOf(call.arguments)) : undefined;
}

function jwkKeyType(an: Analyzer, e: ts.Expression): KeyType | undefined {
  const jwk = an.evaluate(e);
  const kty = propStr(an, jwk, 'kty');
  const crv = propStr(an, jwk, 'crv');
  if (kty === 'RSA') return { type: 'rsa' };
  if (kty === 'EC') return { type: 'ec', curve: crv };
  if (kty === 'OKP' && crv !== undefined) return { type: crv.toLowerCase() };
  return undefined;
}

/**
 * Value expressions of an inline object literal. undefined when a spread, a computed
 * name, an accessor or a duplicate makes the set of properties uncertain.
 */
function literalMembers(obj: ts.ObjectLiteralExpression): Map<string, ts.Expression> | undefined {
  const out = new Map<string, ts.Expression>();
  for (const p of obj.properties) {
    if (!ts.isPropertyAssignment(p) && !ts.isShorthandPropertyAssignment(p)) return undefined;
    if (ts.isComputedPropertyName(p.name) || out.has(p.name.text)) return undefined;
    out.set(p.name.text, ts.isPropertyAssignment(p) ? p.initializer : p.name);
  }
  return out;
}

/** Type of a key value: KeyObject, or an encoding of it returned by generateKeyPair. */
function keyType(an: Analyzer, expr: ts.Expression, scope: ts.Node, hops: number): KeyType | undefined {
  if (hops > MAX_HOPS) return undefined;
  const e = unwrap(expr);
  if (ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e)) {
    const name = ts.isPropertyAccessExpression(e) ? e.name.text : an.str(e.argumentExpression);
    return name === undefined ? undefined : pairType(an, e.expression, name, scope, hops + 1);
  }
  if (ts.isCallExpression(e)) {
    const fn = nodeCryptoFn(an, e.expression);
    const arg = an.argumentsOf(e.arguments)[0];
    if ((fn !== 'createPrivateKey' && fn !== 'createPublicKey') || !arg) return undefined;
    const input = unwrap(arg);
    if (!ts.isObjectLiteralExpression(input)) return keyType(an, input, scope, hops + 1);
    const members = literalMembers(input);
    const key = members?.get('key');
    if (!members || !key) return undefined;
    const format = members.get('format');
    if (format && an.str(format) === 'jwk') return jwkKeyType(an, key);
    return keyType(an, key, scope, hops + 1);
  }
  if (!ts.isIdentifier(e)) return undefined;
  const decl = localBinding(an, e, scope);
  if (!decl) return undefined;
  if (ts.isParameter(decl)) return callbackKeyType(an, decl);
  if (ts.isVariableDeclaration(decl)) return decl.initializer && keyType(an, decl.initializer, scope, hops + 1);
  if (!ts.isBindingElement(decl) || decl.initializer || decl.dotDotDotToken) return undefined;
  const source = decl.parent.parent;
  const member = decl.propertyName ?? decl.name;
  if (!ts.isObjectBindingPattern(decl.parent) || !ts.isVariableDeclaration(source) || !source.initializer) return undefined;
  if (!ts.isIdentifier(member) && !ts.isStringLiteral(member)) return undefined;
  return pairType(an, source.initializer, member.text, scope, hops + 1);
}

export interface SigningKey extends KeyType {
  /** An options object next to the key sets `padding` (changes the RSA scheme). */
  paddingOverride: boolean;
}

/** Key argument of sign/verify: a key, or an inline `{ key, ...options }` object. */
export function signingKey(an: Analyzer, arg: ts.Expression | undefined): SigningKey | undefined {
  if (!arg) return undefined;
  const scope = scopeOf(arg);
  const e = unwrap(arg);
  if (!ts.isObjectLiteralExpression(e)) {
    const k = keyType(an, e, scope, 0);
    return k && { ...k, paddingOverride: false };
  }
  const members = literalMembers(e);
  const key = members?.get('key');
  if (!members || !key) return undefined;
  const k = keyType(an, key, scope, 0);
  return k && { ...k, paddingOverride: members.has('padding') };
}

/** Common key type of diffieHellman({ privateKey, publicKey }): both sides must agree. */
export function agreementKey(an: Analyzer, arg: ts.Expression | undefined): KeyType | undefined {
  const e = arg && unwrap(arg);
  if (!e || !ts.isObjectLiteralExpression(e)) return undefined;
  const members = literalMembers(e);
  if (!members) return undefined;
  const scope = scopeOf(e);
  const known = ['privateKey', 'publicKey'].flatMap((n) => {
    const v = members.get(n);
    const k = v && keyType(an, v, scope, 0);
    return k ? [k] : [];
  });
  const [a, b] = known;
  return a && b && (a.type !== b.type || a.curve !== b.curve) ? undefined : a;
}
