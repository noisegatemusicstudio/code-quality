// Test classification: unit
// Review status: Not Reviewed
// Evidence: synthetic
// Scope: Reads this repository's own package.json, .npmrc, guardrails config and skills; it fails if a retired shared-config package or tool name returns. No engine is run.
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { test } from 'node:test';

const root = new URL('../../', import.meta.url);
const read = (path: string) => readFileSync(new URL(path, root), 'utf8');

await test('shared config is @pamirascent/code-governance with its registry mapped', () => {
  const pkg = JSON.parse(read('package.json')) as {
    devDependencies: Record<string, string>;
    scripts: Record<string, string>;
  };
  assert.match(
    pkg.devDependencies['@pamirascent/code-governance'] ?? '',
    /^\^11\./,
  );
  assert.equal(pkg.devDependencies['@buildproveship/config'], undefined);
  assert.equal(pkg.scripts['check:guardrails'], 'buildproveship-guardrails');
  assert.match(
    read('.npmrc'),
    /^@pamirascent:registry=https:\/\/npm\.pkg\.github\.com$/m,
  );
});

await test('retired shared-config names do not return', () => {
  assert.equal(
    existsSync(new URL('releaseready-guardrails.json', root)),
    false,
  );
  assert.ok(existsSync(new URL('buildproveship-guardrails.json', root)));
  const retired = /@buildproveship\/config|@releaseready\/config/;
  for (const file of [
    'package.json',
    'buildproveship-guardrails.json',
    'AGENTS.md',
    'CLAUDE.md',
    '.github/workflows/ci.yml',
    '.github/workflows/quality.yml',
    '.github/workflows/quality-scan.yml',
  ]) {
    assert.doesNotMatch(read(file), retired, file);
  }
});
