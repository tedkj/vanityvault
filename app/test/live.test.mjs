// Run the real hunt state with the core's messages in the orders they can arrive.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { runInNewContext } from 'node:vm';
import ts from 'typescript';

const source = readFileSync(new URL('../src/lib/live.svelte.ts', import.meta.url), 'utf8');
const { outputText } = ts.transpileModule(source, {
  compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
});

function setup() {
  const api = {};
  runInNewContext(outputText, { exports: api, $state: (value) => value });
  return api;
}

test('a hunt whose progress is late is still running until the core says it is over', (t) => {
  t.mock.timers.enable({ apis: ['setInterval', 'setTimeout', 'Date'] });
  const { live, starting, confirmed, over } = setup();
  starting(1);
  assert.equal(live.running, false);
  // Running from the core's answer to the start, before the first progress.
  confirmed(1);
  assert.equal(live.running, true);
  t.mock.timers.tick(60_000);
  assert.equal(live.running, true);
  assert.equal(over(1), true);
  assert.equal(live.running, false);
});

test('progress that arrives after the end does not bring a hunt back', () => {
  const { live, starting, confirmed, over } = setup();
  starting(1);
  // A hunt can find its key before the window hears that it started.
  over(1);
  confirmed(1);
  assert.equal(live.running, false);
});

test('news about an earlier hunt says nothing about this one', () => {
  const { live, starting, confirmed, over } = setup();
  starting(1);
  confirmed(1);
  starting(2);
  confirmed(1);
  assert.equal(live.running, false);
  confirmed(2);
  assert.equal(over(1), false);
  assert.equal(live.running, true);
});
