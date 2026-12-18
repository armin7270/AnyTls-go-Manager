import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { PANEL_VERSION } from '../server/core.ts';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

test('PANEL_VERSION matches package.json version', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  assert.equal(PANEL_VERSION, pkg.version);
});

test('CHANGELOG top entry matches panel version', () => {
  const changelog = fs.readFileSync(path.join(root, 'CHANGELOG.md'), 'utf8');
  const m = changelog.match(/^## (\d+\.\d+\.\d+) /m);
  assert.ok(m, 'changelog has a version heading');
  assert.equal(m[1], PANEL_VERSION);
});
