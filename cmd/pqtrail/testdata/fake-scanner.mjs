// Test-only stand-in for scanners/jsts/dist/cli.js: prints a fixed CBOM.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
if (process.argv[2] !== 'scan' || !process.argv[3]) { process.stderr.write('usage: scan <root>\n'); process.exit(2); }
const here = path.dirname(fileURLToPath(import.meta.url));
process.stdout.write(fs.readFileSync(path.join(here, 'fake.cbom.json')));
