// Starts the server on this PC with an empty throwaway database, runs the checks against it and
// stops it again. Nothing here talks to Cloudflare or to the real database.
//
//   node test/run.mjs           run the checks
//   node test/run.mjs --serve   only start the local server and keep it running (for the app's own test)

import { spawn, execSync } from 'node:child_process';
import { rmSync } from 'node:fs';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';

const PORT = 8791;
const URL_ = `http://127.0.0.1:${PORT}`;
const STATE = '.wrangler/test-state';
const serve = process.argv.includes('--serve');

rmSync(STATE, { recursive: true, force: true });
execSync(`npx wrangler d1 migrations apply DB --local --persist-to ${STATE}`, { stdio: 'pipe', env: { ...process.env, CI: '1' } });
const server = spawn(`npx wrangler dev --local --port ${PORT} --ip 127.0.0.1 --persist-to ${STATE} --show-interactive-dev-session=false --test-scheduled`, {
  shell: true,
  stdio: 'pipe',
});
const stop = () => {
  try {
    execSync(`taskkill /pid ${server.pid} /T /F`, { stdio: 'ignore' });
  } catch {}
};
process.on('exit', stop);
process.on('SIGINT', () => process.exit(1));

for (let i = 0; ; i++) {
  try {
    if ((await fetch(`${URL_}/v1/health`)).ok) break;
  } catch {}
  if (i > 120) throw new Error('the local server did not start');
  await new Promise((r) => setTimeout(r, 250));
}
if (serve) {
  console.log(`serving on ${URL_}`);
  await new Promise(() => {});
}

// --- helpers

const b64 = (n) => randomBytes(n).toString('base64');
const hexId = (n) => randomBytes(n).toString('hex');
async function call(path, body, token) {
  const res = await fetch(`${URL_}/v1/${path}`, {
    method: 'POST',
    // Each check gets its own sender address, so the per-address limit is only met where it is tested.
    headers: { 'content-type': 'application/json', 'cf-connecting-ip': sender, ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });
  return { status: res.status, ...(await res.json()) };
}
const wrappedKey = () => ({ nonce: b64(24), ct: b64(48) });
function newAccount(name) {
  return {
    account_id: hexId(16),
    username: name,
    salt: b64(16),
    kdf: { m_kib: 64, t: 1, p: 1 },
    auth_key: b64(32),
    wrapped_key: wrappedKey(),
    recovery_auth: b64(32),
    wrapped_key_recovery: wrappedKey(),
  };
}
const entry = (id = hexId(8)) => ({ id, nonce: b64(24), ct: b64(150) });

let passed = 0;
let checks = 0;
let sender = '10.0.0.0';
async function check(name, fn) {
  sender = `10.0.0.${++checks}`;
  try {
    await fn();
    passed++;
    console.log(`ok   ${name}`);
  } catch (e) {
    console.log(`FAIL ${name}\n     ${e.message.split('\n').join('\n     ')}`);
    process.exitCode = 1;
  }
}

// --- the checks

const ann = newAccount('annika');
const bob = newAccount('bob.bobsen');
let annToken, bobToken;

await check('register, and a taken username is refused', async () => {
  const r = await call('register', ann);
  assert.equal(r.status, 200);
  annToken = r.token;
  bobToken = (await call('register', bob)).token;
  assert.equal((await call('register', { ...newAccount('ANNIKA') })).status, 409);
  assert.equal((await call('register', { ...newAccount('x') })).status, 400);
  assert.equal((await call('register', { ...newAccount('carlos'), auth_key: 'short' })).status, 400);
  assert.equal((await call('register', { ...newAccount('carlos'), kdf: { m_kib: 1, t: 1, p: 1 } })).status, 400);
});

await check('prelogin: real salt for a real name, a stable made-up one otherwise', async () => {
  const real = await call('prelogin', { username: 'Annika' });
  assert.equal(real.salt, ann.salt);
  assert.deepEqual(real.kdf, ann.kdf);
  const a = await call('prelogin', { username: 'nobody' });
  const b = await call('prelogin', { username: 'nobody' });
  const c = await call('prelogin', { username: 'nobody2' });
  assert.equal(a.status, 200);
  assert.equal(a.salt, b.salt);
  assert.notEqual(a.salt, c.salt);
  assert.equal(Buffer.from(a.salt, 'base64').length, 16);
});

await check('login gives back the wrapped key; a wrong key and an unknown name look the same', async () => {
  const good = await call('login', { username: 'annika', auth_key: ann.auth_key });
  assert.equal(good.status, 200);
  assert.equal(good.account_id, ann.account_id);
  assert.deepEqual(good.wrapped_key, ann.wrapped_key);
  const wrong = await call('login', { username: 'annika', auth_key: b64(32) });
  const ghost = await call('login', { username: 'ghostly', auth_key: b64(32) });
  assert.equal(wrong.status, 401);
  assert.deepEqual(wrong, ghost);
  assert.equal((await call('login', { username: 'annika', auth_key: ann.recovery_auth })).status, 401);
  await call('login', { username: 'annika', auth_key: ann.auth_key });
});

await check('entries: store, overwrite, page through, delete', async () => {
  const mine = [entry(), entry(), entry()];
  assert.equal((await call('entries/put', { entries: mine }, annToken)).stored, 3);
  const changed = { ...mine[0], ct: b64(160) };
  await call('entries/put', { entries: [changed] }, annToken);
  const list = await call('entries/list', {}, annToken);
  assert.equal(list.entries.length, 3);
  assert.equal(list.more, false);
  assert.equal(list.entries.find((e) => e.id === changed.id).ct, changed.ct);
  assert.deepEqual(Object.keys(list.entries[0]).sort(), ['ct', 'id', 'nonce', 'updated']);
  assert.equal((await call('entries/delete', { ids: [mine[1].id, hexId(8)] }, annToken)).deleted, 1);
  assert.equal((await call('entries/list', {}, annToken)).entries.length, 2);
  const after = (await call('entries/list', { after: 'ffffffffffffffff' }, annToken)).entries;
  assert.equal(after.length, 0);
});

await check('one account cannot see or touch another', async () => {
  const hers = (await call('entries/list', {}, annToken)).entries;
  assert.equal((await call('entries/list', {}, bobToken)).entries.length, 0);
  assert.equal((await call('entries/delete', { ids: hers.map((e) => e.id) }, bobToken)).deleted, 0);
  // The same id in another account is a separate entry.
  await call('entries/put', { entries: [{ ...hers[0], ct: b64(99) }] }, bobToken);
  assert.equal((await call('entries/list', {}, annToken)).entries.find((e) => e.id === hers[0].id).ct, hers[0].ct);
});

await check('no token, a bad token and bad input are refused', async () => {
  assert.equal((await call('entries/list', {})).status, 401);
  assert.equal((await call('entries/list', {}, b64(32))).status, 401);
  assert.equal((await call('entries/put', { entries: [] }, annToken)).status, 400);
  assert.equal((await call('entries/put', { entries: [{ ...entry(), id: 'not-hex' }] }, annToken)).status, 400);
  assert.equal((await call('entries/put', { entries: [{ ...entry(), ct: b64(900) }] }, annToken)).status, 400);
  assert.equal((await call('entries/put', { entries: Array.from({ length: 201 }, () => entry()) }, annToken)).status, 400);
  assert.equal((await call('entries/put', 'not json', annToken)).status, 400);
  assert.equal((await call('entries/put', '[1]', annToken)).status, 400);
  assert.equal((await call('nope', {})).status, 404);
  assert.equal((await call('__proto__', {})).status, 404);
  assert.equal((await fetch(`${URL_}/v1/login`)).status, 404);
  assert.equal((await call('entries/put', JSON.stringify({ pad: 'x'.repeat(700_000) }), annToken)).status, 413);
});

await check('a full batch of 200 goes in, in one request', async () => {
  const many = Array.from({ length: 200 }, () => entry());
  assert.equal((await call('entries/put', { entries: many }, bobToken)).stored, 200);
  assert.equal((await call('entries/list', {}, bobToken)).entries.length, 201);
});

await check('an account holds 1,000 keys; overwriting still works when full', async () => {
  const dan = newAccount('dan.danielsen');
  const token = (await call('register', dan)).token;
  const ids = [];
  for (let i = 0; i < 5; i++) {
    const batch = Array.from({ length: 200 }, () => entry());
    ids.push(...batch.map((e) => e.id));
    assert.equal((await call('entries/put', { entries: batch }, token)).stored, 200);
  }
  const full = await call('entries/put', { entries: [entry()] }, token);
  assert.equal(full.status, 413);
  assert.match(full.error, /1,000 keys/);
  assert.equal((await call('entries/put', { entries: [entry(ids[0])] }, token)).stored, 1);
});

await check('changing the password needs the old one and signs everyone else out', async () => {
  const next = { salt: b64(16), kdf: { m_kib: 64, t: 1, p: 1 }, new_auth_key: b64(32), wrapped_key: wrappedKey() };
  assert.equal((await call('password', { ...next, auth_key: b64(32) }, annToken)).status, 403);
  const other = (await call('login', { username: 'annika', auth_key: ann.auth_key })).token;
  const done = await call('password', { ...next, auth_key: ann.auth_key }, annToken);
  assert.equal(done.status, 200);
  assert.equal((await call('entries/list', {}, annToken)).status, 401);
  assert.equal((await call('entries/list', {}, other)).status, 401);
  assert.equal((await call('entries/list', {}, done.token)).entries.length, 2);
  assert.equal((await call('login', { username: 'annika', auth_key: ann.auth_key })).status, 401);
  const again = await call('login', { username: 'annika', auth_key: next.new_auth_key });
  assert.deepEqual(again.wrapped_key, next.wrapped_key);
  assert.equal((await call('prelogin', { username: 'annika' })).salt, next.salt);
  Object.assign(ann, { auth_key: next.new_auth_key, salt: next.salt });
  annToken = again.token;
});

await check('the recovery key sets a new password', async () => {
  assert.equal((await call('recover/start', { username: 'annika', recovery_auth: b64(32) })).status, 401);
  const start = await call('recover/start', { username: 'annika', recovery_auth: ann.recovery_auth });
  assert.equal(start.account_id, ann.account_id);
  assert.deepEqual(start.wrapped_key_recovery, ann.wrapped_key_recovery);
  const next = { salt: b64(16), kdf: { m_kib: 64, t: 1, p: 1 }, auth_key: b64(32), wrapped_key: wrappedKey() };
  assert.equal((await call('recover/finish', { username: 'annika', recovery_auth: b64(32), ...next })).status, 401);
  const done = await call('recover/finish', { username: 'annika', recovery_auth: ann.recovery_auth, ...next });
  assert.equal(done.status, 200);
  assert.equal((await call('entries/list', {}, annToken)).status, 401);
  assert.equal((await call('entries/list', {}, done.token)).entries.length, 2);
  assert.equal((await call('login', { username: 'annika', auth_key: next.auth_key })).status, 200);
  annToken = done.token;
  ann.auth_key = next.auth_key;
});

await check('logout ends the session', async () => {
  const t = (await call('login', { username: 'annika', auth_key: ann.auth_key })).token;
  assert.equal((await call('logout', {}, t)).status, 200);
  assert.equal((await call('entries/list', {}, t)).status, 401);
});

await check('five wrong tries lock the name, with or without an account behind it', async () => {
  for (const name of ['bob.bobsen', 'made-up-name']) {
    for (let i = 0; i < 5; i++) assert.equal((await call('login', { username: name, auth_key: b64(32) })).status, 401);
    const locked = await call('login', { username: name, auth_key: name === 'bob.bobsen' ? bob.auth_key : b64(32) });
    assert.equal(locked.status, 429);
    assert.match(locked.error, /Wait \d+ seconds/);
  }
  // The recovery route is behind the same lock.
  assert.equal((await call('recover/start', { username: 'bob.bobsen', recovery_auth: bob.recovery_auth })).status, 429);
  // A session that is already open keeps working.
  assert.equal((await call('entries/list', {}, bobToken)).status, 200);
});

await check('deleting the account needs the password and removes everything', async () => {
  assert.equal((await call('account/delete', { auth_key: b64(32) }, annToken)).status, 403);
  assert.equal((await call('account/delete', { auth_key: ann.auth_key }, annToken)).status, 200);
  assert.equal((await call('entries/list', {}, annToken)).status, 401);
  assert.equal((await call('login', { username: 'annika', auth_key: ann.auth_key })).status, 401);
  assert.notEqual((await call('prelogin', { username: 'annika' })).salt, ann.salt);
  // The name is free again, and the new account starts empty.
  const fresh = await call('register', newAccount('annika'));
  assert.equal(fresh.status, 200);
  assert.equal((await call('entries/list', {}, fresh.token)).entries.length, 0);
});

await check('the daily cleanup deletes accounts unused for 24 months, and only those', async () => {
  const old = newAccount('old.timer');
  const recent = newAccount('still.here');
  const oldToken = (await call('register', old)).token;
  await call('register', recent);
  await call('entries/put', { entries: [entry()] }, oldToken);
  // 731 days ago, as if nobody had signed in since.
  const ago = Math.floor(Date.now() / 1000) - 731 * 86_400;
  execSync(`npx wrangler d1 execute DB --local --persist-to ${STATE} --command "UPDATE accounts SET last_seen = ${ago} WHERE username = 'old.timer'"`, {
    stdio: 'pipe',
    env: { ...process.env, CI: '1' },
  });
  assert.equal((await fetch(`${URL_}/__scheduled`)).status, 200);
  assert.equal((await call('login', { username: 'old.timer', auth_key: old.auth_key })).status, 401);
  assert.equal((await call('entries/list', {}, oldToken)).status, 401);
  assert.equal((await call('login', { username: 'still.here', auth_key: recent.auth_key })).status, 200);
  // The name is free again.
  assert.equal((await call('register', newAccount('old.timer'))).status, 200);
});

await check('a shared card speed is stored, and anything odd is refused', async () => {
  const good = { card: 'NVIDIA GeForce RTX 2060 SUPER', driver: '591.86', app: '0.3.5', choice: 'reg128', stock_rate: 18170000, alt_rate: 21470000, best_rate: 21500000 };
  assert.equal((await call('speed', good)).status, 200);
  assert.equal((await call('speed', { ...good, choice: 'stock', alt_rate: 0, best_rate: 0 })).status, 200);
  assert.equal((await call('speed', { ...good, card: '' })).status, 400);
  assert.equal((await call('speed', { ...good, card: 'x'.repeat(81) })).status, 400);
  assert.equal((await call('speed', { ...good, card: 'RTX <script>é' })).status, 400);
  assert.equal((await call('speed', { ...good, choice: 'other' })).status, 400);
  assert.equal((await call('speed', { ...good, stock_rate: 1.5 })).status, 400);
  assert.equal((await call('speed', { ...good, stock_rate: 5 })).status, 400);
  assert.equal((await call('speed', { ...good, alt_rate: -1 })).status, 400);
  assert.equal((await call('speed', { ...good, extra: 'y'.repeat(600) })).status, 413);
  const out = execSync(`npx wrangler d1 execute DB --local --persist-to ${STATE} --json --command "SELECT card, driver, choice, stock_rate, alt_rate, best_rate FROM speeds ORDER BY id"`, {
    stdio: 'pipe',
    env: { ...process.env, CI: '1' },
  });
  const rows = JSON.parse(out.toString())[0].results;
  assert.equal(rows.length, 2);
  assert.deepEqual(rows[0], { card: good.card, driver: '591.86', choice: 'reg128', stock_rate: 18170000, alt_rate: 21470000, best_rate: 21500000 });
});

await check('one sender address gets 30 sign-in calls a minute', async () => {
  const seen = [];
  for (let i = 0; i < 34; i++) seen.push((await call('prelogin', { username: 'someone' })).status);
  assert.deepEqual(seen.slice(0, 30), Array(30).fill(200));
  assert.equal(seen[33], 429);
});

console.log(`\n${passed} checks passed${process.exitCode ? ', SOME FAILED' : ''}`);
process.exit(process.exitCode ?? 0);
