import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
const app=fs.readFileSync('src/App.tsx','utf8');
const css=fs.readFileSync('src/index.css','utf8');
const i18n=fs.readFileSync('src/lib/i18n.ts','utf8');
test('exact stitch labels and brand',()=>{
 assert.ok(i18n.includes("navInbounds: 'ورودی‌ها'"));
 assert.ok(app.includes('TipUI Panel'));
 assert.ok(!app.includes('TIPUI PANEL'));
 assert.ok(app.includes("{lang === 'fa' ? 'FA' : 'EN'}"));
});
test('attached sidebar sticky blurred header flat surfaces',()=>{
 assert.ok(css.includes('1.2.46: exact Stitch'));
 assert.ok(css.includes('border-radius:0'));
 assert.ok(css.includes('position:sticky'));
 assert.ok(css.includes("'Source Code Pro'"));
});
test('phone bottom nav logs item (1.2.50: Armin asked logs reachable on phone, supersedes 5-item Stitch nav)',()=>{
 const bottom=app.slice(app.indexOf('className="bottom-nav"'));
 assert.ok(bottom.slice(0,900).includes("['logs'"));
});
