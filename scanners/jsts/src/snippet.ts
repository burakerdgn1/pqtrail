// Normalised hash of a call or new-expression (ADR 0009 §2, F4-3).
//
// The text of the node is re-scanned. Trivia and the end-of-file token are
// dropped; the remaining token texts are joined with a single U+0020 and
// hashed with SHA-256. Line breaks, comments and repeated spaces therefore
// do not change the hash. The argument text does.

import { createHash } from 'node:crypto';
import ts from 'typescript';

const DROPPED = new Set<ts.SyntaxKind>([
  ts.SyntaxKind.EndOfFileToken,
  ts.SyntaxKind.WhitespaceTrivia,
  ts.SyntaxKind.NewLineTrivia,
  ts.SyntaxKind.SingleLineCommentTrivia,
  ts.SyntaxKind.MultiLineCommentTrivia,
]);

/** `sha256:` + hex(sha256(utf8 of the normalised token text)). */
export function snippetHash(node: ts.CallExpression | ts.NewExpression, sourceFile: ts.SourceFile): string {
  const text = node.getText(sourceFile);
  // createScanner's third argument is the language variant (standard or JSX),
  // which is what the file's script kind selects.
  const scanner = ts.createScanner(ts.ScriptTarget.Latest, false, sourceFile.languageVariant, text);
  const parts: string[] = [];
  for (;;) {
    const kind = scanner.scan();
    if (kind === ts.SyntaxKind.EndOfFileToken) break;
    if (DROPPED.has(kind)) continue;
    parts.push(scanner.getTokenText());
  }
  return `sha256:${createHash('sha256').update(parts.join('\u0020'), 'utf8').digest('hex')}`;
}
