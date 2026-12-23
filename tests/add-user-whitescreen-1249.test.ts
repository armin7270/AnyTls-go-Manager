// 1.2.49 regression: fresh Japan server (panel 1.2.49, 12 seeded inbounds,
// 0 configs/users, no SSL yet -> panel opened over plain HTTP by IP).
// Clicking «کانفیگ جدید» white-screened the whole app:
// PAGEERROR crypto.randomUUID is not a function — randomUUID only exists
// in secure contexts, and ConfigFormModal called it during render init.
// Reproduced in headless Chromium at http://panel.test (isSecureContext
// false, 12 inbounds / 0 users): body went empty on the click.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { PANEL_VERSION } from '../server/core.ts';
import { generateUuid } from '../src/lib/formatters.ts';

test('version 1.2.49', () => assert.equal(PANEL_VERSION, '1.2.56'));

test('generateUuid returns a valid v4 uuid without crypto.randomUUID', () => {
  const seen = new Set<string>();
  for (let i = 0; i < 200; i++) {
    const id = generateUuid();
    assert.match(id, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    seen.add(id);
  }
  assert.equal(seen.size, 200);
});

test('frontend never calls crypto.randomUUID (insecure-context crash)', () => {
  for (const file of ['src/App.tsx', 'src/lib/api.ts', 'src/main.tsx']) {
    const src = fs.readFileSync(new URL(`../${file}`, import.meta.url), 'utf8');
    assert.ok(!src.includes('crypto.randomUUID'), `${file} must use generateUuid()`);
  }
  const app = fs.readFileSync(new URL('../src/App.tsx', import.meta.url), 'utf8');
  assert.ok(app.includes('generateUuid()'));
});

test('add-user button label is افزودن کاربر جدید / Add new user', () => {
  const i18n = fs.readFileSync(new URL('../src/lib/i18n.ts', import.meta.url), 'utf8');
  assert.ok(i18n.includes("newConfig: 'افزودن کاربر جدید'"));
  assert.ok(i18n.includes("newConfig: 'Add new user'"));
  assert.ok(!i18n.includes("newConfig: 'کانفیگ جدید'"));
});
