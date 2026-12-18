// Every test of the Rust crate has a TypeScript test of the same module and name, or a line in
// parity-exceptions.txt that says why not. Tests of the TypeScript package alone are allowed.
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative, sep } from 'node:path';

const PACKAGE = join(import.meta.dirname, '..');
const REPOSITORY = join(PACKAGE, '..');

function files(directory: string, suffix: string): string[] {
  return readdirSync(directory, { recursive: true, encoding: 'utf8' })
    .filter((path) => path.endsWith(suffix))
    .map((path) => join(directory, path));
}

/** `src/oidc/tests.rs` and `src/oidc/mod.rs` give `oidc`; `src/proxy/cloudflare.rs`, `proxy::cloudflare`. */
function rustModule(root: string, path: string, prefix: string[]): string {
  const parts = relative(root, path).replace(/\.rs$/, '').split(sep);
  if (parts.at(-1) === 'mod' || parts.at(-1) === 'tests') parts.pop();
  return [...prefix, ...parts].join('::');
}

/** `src/oidc/index.test.ts` gives `oidc`; `e2e/keycloak.test.ts`, `e2e::keycloak`. */
function jsModule(root: string, path: string, prefix: string[]): string {
  const parts = relative(root, path).replace(/\.test\.ts$/, '').split(sep);
  if (parts.at(-1) === 'index') parts.pop();
  return [...prefix, ...parts].join('::');
}

function rustTests(): Set<string> {
  const tests = new Set<string>();
  const sources: [string, string[]][] = [
    [join(REPOSITORY, 'src'), []],
    [join(REPOSITORY, 'e2e', 'tests'), ['e2e']],
  ];
  for (const [root, prefix] of sources) {
    for (const path of files(root, '.rs')) {
      let pending = false;
      for (const line of readFileSync(path, 'utf8').split('\n')) {
        if (/^\s*#\[(tokio::)?test\b/.test(line)) {
          pending = true;
          continue;
        }
        if (!pending || /^\s*#\[/.test(line)) continue;
        const name = /^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+(\w+)/.exec(line)?.[1];
        if (name !== undefined) {
          tests.add(`${rustModule(root, path, prefix)}::${name}`);
          pending = false;
        }
      }
    }
  }
  return tests;
}

function jsTests(): Set<string> {
  const tests = new Set<string>();
  const sources: [string, string[]][] = [
    [join(PACKAGE, 'src'), []],
    [join(PACKAGE, 'e2e'), ['e2e']],
  ];
  for (const [root, prefix] of sources) {
    for (const path of files(root, '.test.ts')) {
      for (const match of readFileSync(path, 'utf8').matchAll(/\btest\('([a-z0-9_]+)'/g)) {
        tests.add(`${jsModule(root, path, prefix)}::${match[1]}`);
      }
    }
  }
  return tests;
}

function exceptions(): Map<string, string> {
  const listed = new Map<string, string>();
  for (const line of readFileSync(join(PACKAGE, 'parity-exceptions.txt'), 'utf8').split('\n')) {
    if (line.trim() === '' || line.startsWith('#')) continue;
    const [test = '', reason = ''] = line.split(' — ');
    listed.set(test.trim(), reason.trim());
  }
  return listed;
}

const rust = rustTests();
const js = jsTests();
const excepted = exceptions();
const missing = [...rust].filter((test) => !js.has(test) && !excepted.has(test)).sort();
const stale = [...excepted.keys()].filter((test) => !rust.has(test) || js.has(test)).sort();

console.log(`${rust.size} Rust tests, ${js.size} TypeScript tests, ${missing.length} missing`);
for (const [test, reason] of excepted) console.log(`  excepted: ${test} — ${reason}`);
for (const test of missing) console.error(`  missing: ${test}`);
for (const test of stale) console.error(`  stale exception: ${test}`);
if (missing.length > 0 || stale.length > 0) process.exit(1);
