import { createPublicKey, createVerify, verify } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import jwt from 'jsonwebtoken';
import { jwtVerify } from 'jose';

async function trustedKey(path) {
  return createPublicKey(await readFile(path, 'utf8'));
}

export async function verifyArtifact(file, signature, keyPath) {
  return verify(null, await readFile(file), await trustedKey(keyPath), signature);
}

export async function verifyLegacyArtifact(file, signature, keyPath) {
  const verifier = createVerify('sha256');
  verifier.update(await readFile(file));
  return verifier.verify(await trustedKey(keyPath), signature);
}

export async function verifyAttestation(token, keyPath, issuer) {
  return jwt.verify(token, await trustedKey(keyPath), { issuer });
}

export async function verifyPublisher(token, keyPath) {
  const { payload } = await jwtVerify(token, await trustedKey(keyPath));
  return payload.sub;
}
