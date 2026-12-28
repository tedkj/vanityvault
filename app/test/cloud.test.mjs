// Run the real backup state transitions with disposable IPC responses, no window or network.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { runInNewContext } from 'node:vm';
import ts from 'typescript';

const source = readFileSync(new URL('../src/lib/cloud.svelte.ts', import.meta.url), 'utf8');
const { outputText } = ts.transpileModule(source, {
  compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
});

const status = (name) => ({ signedIn: !!name, username: name, remembered: name, marked: true });
const listing = (address) => ({ entries: [{ address }], unreadable: 0 });

async function setup() {
  const engine = { backupStatus: async () => status('first'), backupList: async () => listing('one') };
  const modules = new Map([['./engine', { engine }], ['./prefs', { prefs: { autoBackup: false } }]]);
  const api = {};
  // The state module uses $state only for initial values. No subscriptions are needed here.
  runInNewContext(outputText, { exports: api, require: (name) => modules.get(name), $state: (value) => value, setInterval: (...a) => setInterval(...a), clearInterval: (t) => clearInterval(t) });
  await api.sync();
  return { engine, ...api };
}

test('a lock invalidates pending status and listing responses', async () => {
  const { cloud, engine, sync, load, reset } = await setup();
  const oldStatus = Promise.withResolvers();
  const oldList = Promise.withResolvers();
  engine.backupStatus = () => oldStatus.promise;
  engine.backupList = () => oldList.promise;
  const pending = Promise.all([sync(), load()]);
  reset();
  oldStatus.resolve(status('first'));
  oldList.resolve(listing('one'));
  await pending;
  assert.equal(cloud.signedIn, false);
  assert.equal(cloud.loaded, false);
  assert.equal(cloud.remote.length, 0);
});

test('an older response cannot overwrite the latest listing', async () => {
  const { cloud, engine, load } = await setup();
  const old = Promise.withResolvers();
  engine.backupList = () => old.promise;
  const pending = load();
  engine.backupList = async () => listing('latest');
  await load();
  old.resolve(listing('old'));
  await pending;
  assert.equal(cloud.remote[0].address, 'latest');
});

test('a failed refresh finishing after a new sign-in cannot invalidate the new list', async () => {
  const { cloud, engine, load, reset, sync } = await setup();
  const statusStarted = Promise.withResolvers();
  const delayed = Promise.withResolvers();
  engine.backupStatus = () => { statusStarted.resolve(); return delayed.promise; };
  engine.backupList = async () => { throw Error('offline'); };
  const pending = load();
  await statusStarted.promise;
  reset();
  engine.backupStatus = async () => status('second');
  engine.backupList = async () => listing('two');
  await sync();
  await load();
  delayed.resolve(status('first'));
  await pending;
  assert.equal(cloud.username, 'second');
  assert.equal(cloud.loaded, true);
  assert.equal(cloud.remote[0].address, 'two');
});

test('an expired listing signs out and clears previous results', async () => {
  const { cloud, engine, load } = await setup();
  await load();
  engine.backupStatus = async () => status('');
  engine.backupList = async () => { throw Error('signed out'); };
  await load();
  assert.equal(cloud.ended, 'first');
  assert.equal(cloud.signedIn, false);
  assert.equal(cloud.remote.length, 0);
});

test('a failed upload and refresh keep the original error and clear stale results', async () => {
  const { cloud, engine, upload, load } = await setup();
  await load();
  engine.backupUpload = async () => { throw Error('upload interrupted'); };
  engine.backupList = async () => { throw Error('offline'); };
  assert.equal(await upload(['one']), false);
  assert.match(cloud.err, /upload interrupted/);
  assert.equal(cloud.busy, '');
  assert.equal(cloud.loaded, false);
  assert.equal(cloud.remote.length, 0);
});

test('a restore finishing after lock cannot refresh the new vault', async () => {
  const { cloud, engine, reset, restore } = await setup();
  const delayed = Promise.withResolvers();
  engine.backupRestore = () => delayed.promise;
  let refreshed = false;
  const pending = restore(['one'], () => (refreshed = true));
  reset();
  delayed.resolve(1);
  assert.equal(await pending, false);
  assert.equal(refreshed, false);
  assert.equal(cloud.note, '');
});

test('a restore that was not written is an error each time, and only the one that was gives the count', async () => {
  const { cloud, engine, restore } = await setup();
  let refreshed = 0;
  let writable = false;
  engine.backupRestore = async () => { if (!writable) throw 'Could not save the vault file: access denied'; return 2; };
  for (let i = 0; i < 2; i++) {
    assert.equal(await restore(['one', 'two'], () => refreshed++), false);
    assert.match(cloud.err, /Could not save the vault file/);
    assert.equal(cloud.note, '');
  }
  assert.equal(refreshed, 0);
  writable = true;
  assert.equal(await restore(['one', 'two'], () => refreshed++), true);
  assert.equal(cloud.note, '2 keys restored to the vault on this PC.');
  assert.equal(cloud.err, '');
  assert.equal(refreshed, 1);
});

test('after an outage the listing comes back by itself', async (t) => {
  t.mock.timers.enable({ apis: ['setInterval'] });
  const { cloud, engine, keepListed, load, reset } = await setup();
  const stop = keepListed();
  const settle = () => new Promise(setImmediate);
  let online = true;
  let asked = 0;
  engine.backupList = async () => { asked++; if (!online) throw 'Could not reach the VanityCloud server.'; return listing('one'); };
  await load();
  t.mock.timers.tick(300_000);
  assert.equal(asked, 1); // A listing that worked is not fetched over and over.
  online = false;
  await assert.rejects(load());
  assert.equal(cloud.loaded, false);
  t.mock.timers.tick(30_000);
  await settle();
  assert.equal(cloud.loaded, false);
  online = true;
  t.mock.timers.tick(30_000);
  await settle();
  assert.equal(cloud.loaded, true);
  assert.equal(cloud.remote[0].address, 'one');
  // Signed out or stopped, it asks nothing.
  asked = 0;
  reset();
  t.mock.timers.tick(300_000);
  cloud.signedIn = true;
  stop();
  t.mock.timers.tick(300_000);
  assert.equal(asked, 0);
});
