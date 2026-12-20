import { generateKeyPairSync } from 'node:crypto';
import * as ns from './algs.js';
import curvesDefault from './algs';
import { DIGEST, algs, curves, digestFn } from './index';

export const a = digestFn(ns.DIGEST);
export const b = digestFn( DIGEST);
export const c = digestFn(algs.DIGEST);
export const d = generateKeyPairSync('ec', { namedCurve: curvesDefault.signing });
export const e = generateKeyPairSync('ec', { namedCurve: curves.signing, });
