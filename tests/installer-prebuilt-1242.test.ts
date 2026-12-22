import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { PANEL_VERSION } from '../server/core';

const root = path.resolve(import.meta.dirname, '..');
const read = (f: string) => fs.readFileSync(path.join(root, f), 'utf8');

test('version is 1.2.43', () => assert.equal(PANEL_VERSION, '1.2.49'));

test('installer never runs npm/build on server', () => {
  const sh = read('install.sh');
  const code = sh.split('\n').filter((l) => !l.trim().startsWith('#')).join('\n');
  assert.doesNotMatch(code, /npm (ci|install|run)/);
  assert.match(sh, /sha256sum -c SHA256SUMS/);
  assert.match(sh, /Prebuilt dist\/ is missing/);
  assert.match(sh, /trap installer_recovery EXIT/);
});

test('tip-ui rollback does not npm/build', () => {
  const code = read('bin/tip-ui').split('\n').filter((l) => !l.trim().startsWith('#')).join('\n');
  assert.doesNotMatch(code, /npm (ci|install|run)/);
});

test('server bundle has no external packages', () => {
  const pkg = JSON.parse(read('package.json'));
  assert.doesNotMatch(pkg.scripts.build, /packages=external/);
  assert.match(pkg.scripts.build, /esbuild server\.ts --bundle/);
});

test('prebuilt dist ships with checksums', () => {
  assert.ok(fs.existsSync(path.join(root, 'dist/server.cjs')));
  assert.ok(fs.existsSync(path.join(root, 'dist/index.html')));
  const sums = read('dist/SHA256SUMS');
  assert.match(sums, /server\.cjs/);
  assert.match(sums, /index\.html/);
});
