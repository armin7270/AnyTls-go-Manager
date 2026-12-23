// 1.2.32: profile delete speed. Deleting an All profile (44 configs
// with 4 locations) took ~1-2 minutes: bulk-action deleted members
// sequentially, every member delete re-synced ALL traffic counters
// (nftAddConfigRules -> ensureNftSetup + counter list per config) and
// fully reconciled its consolidated core (sing-box SIGHUP wait / Xray
// restart per member). These guards pin the batched shape.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { PANEL_VERSION } from '../server/core';

const serverTs = fs.readFileSync(path.join(process.cwd(), 'server.ts'), 'utf8');

test('version is 1.2.40', () => {
  assert.equal(PANEL_VERSION, '1.2.52');
});

test('bulk-action batches cores, syncs traffic once, defers cleanup', () => {
  const bulk = serverTs.slice(
    serverTs.indexOf("api.post('/configs/bulk-action'"),
    serverTs.indexOf("const editProfileHandler"),
  );
  assert.match(bulk, /beginCoreBatch\(\)/);
  assert.match(bulk, /await endCoreBatch\(\)/);
  assert.match(bulk, /runCleanupBatch\(cleanup\)/);
  // Exactly one traffic sync for the whole bulk action, members skip it.
  assert.equal((bulk.match(/syncTrafficCounters\(\)/g) || []).length, 1);
  assert.match(bulk, /deleteConfig\(cfg, \{ skipTrafficSync: true, cleanup \}\)/);
  assert.match(bulk, /deactivateConfig\(cfg, 'disabled', \{ skipTrafficSync: true, cleanup \}\)/);
});

test('delete/deactivate honour skipTrafficSync and deferred cleanup', () => {
  assert.match(serverTs, /interface ConfigTeardownOpts/);
  assert.match(serverTs, /if \(!opts\?\.skipTrafficSync\) await syncTrafficCounters\(\)/);
  assert.match(serverTs, /deferOrRun\(opts, \(\) => nftRemoveConfigRules/);
  assert.match(serverTs, /deferOrRun\(opts, \(\) => ufwDelete/);
  // Single-config delete keeps the old immediate semantics (no opts).
  assert.match(serverTs, /await deleteConfig\(cfg\);/);
});

test('endCoreBatch reconciles pending profiles in parallel', () => {
  const end = serverTs.slice(
    serverTs.indexOf('async function endCoreBatch'),
    serverTs.indexOf('async function startAnyTlsServer'),
  );
  assert.match(end, /Promise\.all\(pending\.map/);
});

test('nft setup/counter keys and ufw status are cached with invalidation', () => {
  assert.match(serverTs, /nftSetupCacheAt/);
  assert.match(serverTs, /nftCounterKeysCache/);
  assert.match(serverTs, /function invalidateNftCaches/);
  assert.match(serverTs, /ufwActiveCache/);
  assert.match(serverTs, /async function ufwIsActive/);
  // Teardown and counter-read failure must not leave a stale setup cache.
  const teardown = serverTs.slice(
    serverTs.indexOf('async function nftTeardown'),
    serverTs.indexOf('async function syncTrafficCounters'),
  );
  assert.match(teardown, /invalidateNftCaches\(\)/);
});

test('sales enable/disable/renew and expiry rebuild are batched too', () => {
  assert.ok((serverTs.match(/beginCoreBatch\(\)/g) || []).length >= 7);
  assert.match(serverTs, /deactivateConfig\(member, 'disabled', \{ skipTrafficSync: true, cleanup \}\)/);
});
