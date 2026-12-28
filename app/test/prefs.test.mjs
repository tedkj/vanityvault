// Load the real preference module against a fresh window's local storage.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { runInNewContext } from 'node:vm';
import ts from 'typescript';

const source = readFileSync(new URL('../src/lib/prefs.ts', import.meta.url), 'utf8');
const { outputText } = ts.transpileModule(source, {
  compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
});

function load(localStorage) {
  const exports = {};
  runInNewContext(outputText, { exports, localStorage });
  return exports.prefs;
}

test('the GPU profile defaults to Normal (desktop) and persists independently of vault preferences', () => {
  const data = new Map();
  const storage = { getItem: (k) => data.get(k) ?? null, setItem: (k, v) => data.set(k, v) };
  const prefs = load(storage);
  assert.equal(prefs.gpuProfile, 'desktop');
  prefs.vaultSort = 'longest';
  prefs.autoBackup = true;
  prefs.gpuProfile = 'maximum';
  const reloaded = load(storage);
  assert.equal(reloaded.gpuProfile, 'maximum');
  reloaded.gpuProfile = 'desktop';
  assert.equal(prefs.gpuProfile, 'desktop');
  assert.equal(prefs.autoBackup, true);
  assert.equal(prefs.vaultSort, 'longest');
  data.set('vv.gpuProfile', 'unknown');
  assert.equal(prefs.gpuProfile, 'desktop');
  data.clear();
  assert.equal(prefs.gpuProfile, 'desktop');
});

test('unavailable local storage leaves the GPU profile usable for this session', () => {
  const fail = () => { throw new Error('Storage unavailable'); };
  const prefs = load({ getItem: fail, setItem: fail });
  assert.equal(prefs.gpuProfile, 'desktop');
  assert.doesNotThrow(() => { prefs.gpuProfile = 'maximum'; });
});
