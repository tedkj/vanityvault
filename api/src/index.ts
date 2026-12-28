// The VanityVault backup server.
//
// It stores locked boxes and nothing that opens them. Everything is encrypted by the app on the
// user's PC before it gets here, so this code never sees a password, a private key or an address.
//
// What the server holds for an account:
// - the username, the password salt and the password-step settings (needed to sign in);
// - SHA-256 of `auth_key`, which proves who is signing in and decrypts nothing;
// - the account's vault key, wrapped twice by the app (once by the password, once by the recovery key);
// - SHA-256 of `recovery_auth`, which proves the user holds the recovery key;
// - entries: an id chosen by the app, a nonce and ciphertext.
//
// Nothing here writes a request body, a key or a token to the logs.

interface Statement {
  bind(...values: unknown[]): Statement;
  first<T = Record<string, unknown>>(): Promise<T | null>;
  all<T = Record<string, unknown>>(): Promise<{ results: T[] }>;
  run(): Promise<{ meta: { changes: number } }>;
}
interface Env {
  DB: { prepare(sql: string): Statement; batch(statements: Statement[]): Promise<unknown[]> };
  RL_AUTH?: { limit(o: { key: string }): Promise<{ success: boolean }> };
  RL_API?: { limit(o: { key: string }): Promise<{ success: boolean }> };
}

const MAX_BODY = 600_000;
const MAX_ENTRIES = 1000;
const MAX_PER_CALL = 200;
const PAGE = 1000;
// A session ends after this long without a call; every call starts the time again.
const SESSION_SECONDS = 12 * 3600;
// An account nobody has signed in to for this long is deleted, with everything in it.
const UNUSED_SECONDS = 730 * 86_400;
// What every app version uses for the password step. Nothing cheaper is stored: whoever got hold
// of this database could try passwords against it, and this is what makes each try slow.
const DEFAULT_KDF = { m_kib: 262_144, t: 3, p: 1 };
// The longest locked box, in base64 characters. A real one is about 250.
const MAX_BOX = 400;
// New accounts in a day: from one network, and from everyone together. So one person can't fill
// the database; if someone with many networks tries, sign-ins and backups still work.
const ACCOUNTS_A_DAY_EACH = 20;
const ACCOUNTS_A_DAY = 1000;
// Shared card speeds: the most the table takes in a day, from everyone together.
const SPEEDS_A_DAY = 5000;

class Fail extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } });
const now = () => Math.floor(Date.now() / 1000);
const enc = new TextEncoder();

function b64(bytes: Uint8Array): string {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}
function hex(bytes: ArrayBuffer): string {
  return [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, '0')).join('');
}
async function sha256(text: string): Promise<string> {
  return hex(await crypto.subtle.digest('SHA-256', enc.encode(text)));
}
/** Compares without stopping at the first difference. */
function same(a: string, b: string): boolean {
  let diff = a.length ^ b.length;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i % (b.length || 1));
  return diff === 0;
}

// --- checks on what the app sends

type Body = Record<string, unknown>;

/** Base64 text of exactly `bytes` bytes, or of at most `max` characters when `bytes` is 0. */
function base64(v: unknown, name: string, bytes: number, max = 0): string {
  const ok = typeof v === 'string' && /^[A-Za-z0-9+/]+={0,2}$/.test(v) && v.length % 4 === 0;
  if (!ok || (bytes ? (v as string).length !== Math.ceil(bytes / 3) * 4 : (v as string).length > max)) throw new Fail(400, `Bad ${name}.`);
  return v as string;
}
function username(v: unknown): string {
  const u = typeof v === 'string' ? v.trim().toLowerCase() : '';
  // A made-up name, never an email address: we don't want to know who anyone is.
  if (u.includes('@')) throw new Fail(400, "Make up a username instead of using your email address. We don't want to know it.");
  if (!/^[a-z0-9][a-z0-9._-]{5,31}$/.test(u)) throw new Fail(400, 'Usernames have 6 to 32 letters, digits, dots, dashes or underscores.');
  return u;
}
function kdf(v: unknown): string {
  const k = (v ?? {}) as Record<string, unknown>;
  const int = (x: unknown, lo: number, hi: number) => Number.isInteger(x) && (x as number) >= lo && (x as number) <= hi;
  if (!int(k.m_kib, DEFAULT_KDF.m_kib, 1_048_576) || !int(k.t, DEFAULT_KDF.t, 10) || !int(k.p, 1, 4)) throw new Fail(400, 'Bad password settings.');
  return JSON.stringify({ m_kib: k.m_kib, t: k.t, p: k.p });
}
/** A wrapped vault key: a 24-byte nonce and 48 bytes of ciphertext. */
function wrapped(v: unknown, name: string): string {
  const w = (v ?? {}) as Record<string, unknown>;
  return JSON.stringify({ nonce: base64(w.nonce, name, 24), ct: base64(w.ct, name, 48) });
}

// --- throttling

/**
 * The network a call comes from: the address itself for IPv4, the first 64 bits for IPv6 (`groups` of 16). One
 * IPv6 customer has at least that many addresses to pick from, so counting them one by one
 * would count nothing.
 */
function network(req: Request, groups = 4): string {
  const ip = req.headers.get('cf-connecting-ip') ?? 'local';
  if (!ip.includes(':')) return ip;
  if (ip.includes('.')) return ip.slice(ip.lastIndexOf(':') + 1);
  const [head, tail] = ip.split('::').map((part) => (part ? part.split(':') : []));
  const all = tail ? [...head, ...Array(Math.max(0, 8 - head.length - tail.length)).fill('0'), ...tail] : head;
  return all.slice(0, groups).map((g) => parseInt(g, 16).toString(16)).join(':');
}

/** Per network: a cap on how fast one sender can call. */
async function limit(req: Request, limiter: Env['RL_API'], what: string) {
  if (limiter && !(await limiter.limit({ key: `${what}:${network(req)}` })).success) throw new Fail(429, 'Too many requests. Wait a minute and try again.');
}

/**
 * The name of a row in `throttle`. A keyed hash, so the table by itself shows no sender's address
 * and no username. (The key is in `meta`: whoever has the whole database can test guesses.) Sign-in tries are counted per username AND network: someone guessing at another
 * person's account locks out themselves, never the owner. For IPv6 a sign-in counts the first 48
 * bits: whole blocks of 65,536 networks are handed out, and each would bring fresh guesses.
 */
async function counter(env: Env, ...what: string[]): Promise<string> {
  return hex(await crypto.subtle.sign('HMAC', await getSaltKey(env), enc.encode(`throttle\n${what.join('\n')}`)));
}

// Wrong tries are counted whether or not the account exists, so the counting can't be used to
// find out which usernames are taken. From the fifth wrong try the wait doubles.
async function gate(env: Env, key: string) {
  const row = await env.DB.prepare('SELECT locked_until FROM throttle WHERE username = ?').bind(key).first<{ locked_until: number }>();
  const wait = (row?.locked_until ?? 0) - now();
  if (wait > 0) throw new Fail(429, `Too many wrong tries. Wait ${wait} seconds and try again.`);
}
async function strike(env: Env, key: string) {
  await env.DB.prepare(
    `INSERT INTO throttle (username, fails, locked_until, updated) VALUES (?1, 1, 0, ?2)
     ON CONFLICT (username) DO UPDATE SET
       locked_until = CASE WHEN fails + 1 >= 5 THEN ?2 + MIN(900, 30 * (1 << MIN(fails - 4, 5))) ELSE 0 END,
       fails = fails + 1, updated = ?2`,
  )
    .bind(key, now())
    .run();
}
const pardon = (env: Env, key: string) => env.DB.prepare('DELETE FROM throttle WHERE username = ?').bind(key).run();

/** Counts a new account against the day's limits. */
async function mayRegister(env: Env, req: Request) {
  const t = now();
  // `fails` counts the accounts and `locked_until` is when the count starts again.
  const mine = await env.DB.prepare(
    `INSERT INTO throttle (username, fails, locked_until, updated) VALUES (?1, 1, ?2 + 86400, ?2)
     ON CONFLICT (username) DO UPDATE SET
       fails = CASE WHEN locked_until <= ?2 THEN 1 ELSE fails + 1 END,
       locked_until = CASE WHEN locked_until <= ?2 THEN ?2 + 86400 ELSE locked_until END,
       updated = ?2
     RETURNING fails`,
  )
    .bind(await counter(env, 'register', network(req)), t)
    .first<{ fails: number }>();
  const all = await env.DB.prepare('SELECT COUNT(*) AS n FROM accounts WHERE created > ?').bind(t - 86_400).first<{ n: number }>();
  if ((mine?.fails ?? 0) > ACCOUNTS_A_DAY_EACH || (all?.n ?? 0) >= ACCOUNTS_A_DAY) {
    throw new Fail(429, 'Too many new accounts today. Try again tomorrow.');
  }
}

// --- sessions

/**
 * Opens a session, but only if the account still has the sign-in proof that was just checked. The
 * password can change, or the account can go, between that check and this write; the condition
 * is part of the write, so an old password can't slip in behind the change.
 */
async function open(env: Env, account: string, authHash: string): Promise<string> {
  const token = b64(crypto.getRandomValues(new Uint8Array(32)));
  const t = now();
  const done = await env.DB.prepare(
    `INSERT INTO sessions (token_hash, account_id, expires)
     SELECT ?1, id, ?2 FROM accounts WHERE id = ?3 AND auth_hash = ?4`,
  )
    .bind(await sha256(token), t + SESSION_SECONDS, account, authHash)
    .run();
  if (!done.meta.changes) throw new Fail(401, 'Wrong username or password.');
  // Every sign-in starts the account's 24 months again.
  await env.DB.prepare('UPDATE accounts SET last_seen = ? WHERE id = ?').bind(t, account).run();
  return token;
}
function bearer(req: Request): string {
  const h = req.headers.get('authorization') ?? '';
  if (!h.startsWith('Bearer ') || h.length > 100) throw new Fail(401, 'You are signed out. Sign in again.');
  return h.slice(7);
}
/** The account behind a live session. Each call moves the session's end SESSION_SECONDS ahead. */
async function account(req: Request, env: Env): Promise<string> {
  const t = now();
  const row = await env.DB.prepare('UPDATE sessions SET expires = ?3 WHERE token_hash = ?1 AND expires > ?2 RETURNING account_id')
    .bind(await sha256(bearer(req)), t, t + SESSION_SECONDS)
    .first<{ account_id: string }>();
  if (!row) throw new Fail(401, 'You are signed out. Sign in again.');
  return row.account_id;
}

// --- the secret behind made-up salts

let saltKey: Promise<CryptoKey> | undefined;
function getSaltKey(env: Env): Promise<CryptoKey> {
  return (saltKey ??= (async () => {
    const fresh = b64(crypto.getRandomValues(new Uint8Array(32)));
    await env.DB.prepare("INSERT OR IGNORE INTO meta (key, value) VALUES ('salt_key', ?)").bind(fresh).run();
    const row = await env.DB.prepare("SELECT value FROM meta WHERE key = 'salt_key'").first<{ value: string }>();
    return crypto.subtle.importKey('raw', enc.encode(row!.value), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  })().catch((e) => {
    saltKey = undefined;
    throw e;
  }));
}

// --- the calls

type Account = { id: string; salt: string; kdf: string; auth_hash: string; wrapped_key: string; recovery_hash: string; wrapped_key_recovery: string };
const find = (env: Env, user: string) => env.DB.prepare('SELECT * FROM accounts WHERE username = ?').bind(user).first<Account>();

const calls: Record<string, (b: Body, env: Env, req: Request) => Promise<unknown>> = {
  // The salt and settings the app needs to turn a password into keys. An unknown username gets a
  // made-up salt that is the same every time, so this call doesn't tell who has an account.
  async prelogin(b, env) {
    const user = username(b.username);
    const row = await find(env, user);
    if (row) return { salt: row.salt, kdf: JSON.parse(row.kdf) };
    const mac = await crypto.subtle.sign('HMAC', await getSaltKey(env), enc.encode(user));
    return { salt: b64(new Uint8Array(mac).slice(0, 16)), kdf: DEFAULT_KDF };
  },

  async register(b, env, req) {
    const user = username(b.username);
    const id = typeof b.account_id === 'string' && /^[0-9a-f]{32}$/.test(b.account_id) ? b.account_id : '';
    if (!id) throw new Fail(400, 'Bad account id.');
    const t = now();
    const authHash = await sha256(base64(b.auth_key, 'key', 32));
    const values = [
      id,
      user,
      base64(b.salt, 'salt', 16),
      kdf(b.kdf),
      authHash,
      wrapped(b.wrapped_key, 'wrapped key'),
      await sha256(base64(b.recovery_auth, 'recovery key', 32)),
      wrapped(b.wrapped_key_recovery, 'wrapped key'),
      t,
      // Set here and not only by the first session: at 0 the daily cleanup would take it for unused.
      t,
    ];
    await mayRegister(env, req);
    const done = await env.DB.prepare(
      `INSERT OR IGNORE INTO accounts (id, username, salt, kdf, auth_hash, wrapped_key, recovery_hash, wrapped_key_recovery, created, last_seen)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
      .bind(...values)
      .run();
    if (!done.meta.changes) throw new Fail(409, 'That username is taken.');
    return { token: await open(env, id, authHash) };
  },

  async login(b, env, req) {
    const user = username(b.username);
    const hash = await sha256(base64(b.auth_key, 'key', 32));
    const tries = await counter(env, 'login', user, network(req, 3));
    await gate(env, tries);
    const row = await find(env, user);
    if (!row || !same(hash, row.auth_hash)) {
      await strike(env, tries);
      throw new Fail(401, 'Wrong username or password.');
    }
    await pardon(env, tries);
    return { token: await open(env, row.id, hash), account_id: row.id, wrapped_key: JSON.parse(row.wrapped_key) };
  },

  async logout(_b, env, req) {
    await env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(await sha256(bearer(req))).run();
    return {};
  },

  // Forgotten password, step 1: prove the recovery key and get the vault key it wraps.
  async 'recover/start'(b, env) {
    const row = await byRecovery(b, env);
    return { account_id: row.id, wrapped_key_recovery: JSON.parse(row.wrapped_key_recovery) };
  },
  // Step 2: set the new password. Everyone signed in to the account is signed out.
  async 'recover/finish'(b, env, req) {
    const row = await byRecovery(b, env);
    const hash = await setPassword(env, row.id, b, 'recovery_hash', row.recovery_hash);
    await pardon(env, await counter(env, 'login', username(b.username), network(req, 3)));
    return { token: await open(env, row.id, hash) };
  },

  async password(b, env, req) {
    const id = await account(req, env);
    const old = await proven(env, id, b.auth_key);
    const hash = await setPassword(env, id, { ...b, auth_key: b.new_auth_key }, 'auth_hash', old);
    return { token: await open(env, id, hash) };
  },

  // A new recovery key in place of the old one. Takes the password; sessions stay as they are.
  async recovery(b, env, req) {
    const id = await account(req, env);
    const hash = await sha256(base64(b.recovery_auth, 'recovery key', 32));
    const key = wrapped(b.wrapped_key_recovery, 'wrapped key');
    // Of two new keys made at once, only one may be shown as the one that works.
    const old = await env.DB.prepare('SELECT recovery_hash FROM accounts WHERE id = ?').bind(id).first<{ recovery_hash: string }>();
    const was = await proven(env, id, b.auth_key);
    const done = await env.DB.prepare('UPDATE accounts SET recovery_hash = ?, wrapped_key_recovery = ? WHERE id = ? AND auth_hash = ? AND recovery_hash = ?')
      .bind(hash, key, id, was, old?.recovery_hash ?? '')
      .run();
    if (!done.meta.changes) throw new Fail(403, 'The password or the recovery key was changed from another PC just now. Try again.');
    return {};
  },

  async 'account/delete'(b, env, req) {
    const id = await account(req, env);
    await proven(env, id, b.auth_key);
    await env.DB.batch([
      env.DB.prepare('DELETE FROM entries WHERE account_id = ?').bind(id),
      env.DB.prepare('DELETE FROM sessions WHERE account_id = ?').bind(id),
      env.DB.prepare('DELETE FROM accounts WHERE id = ?').bind(id),
    ]);
    return {};
  },

  async 'entries/list'(b, env, req) {
    const id = await account(req, env);
    const after = typeof b.after === 'string' ? b.after : '';
    const { results } = await env.DB.prepare('SELECT id, nonce, ct, updated FROM entries WHERE account_id = ? AND id > ? ORDER BY id LIMIT ?')
      .bind(id, after, PAGE + 1)
      .all();
    return { entries: results.slice(0, PAGE), more: results.length > PAGE };
  },

  async 'entries/put'(b, env, req) {
    const id = await account(req, env);
    const list = Array.isArray(b.entries) ? (b.entries as Body[]) : [];
    if (!list.length || list.length > MAX_PER_CALL) throw new Fail(400, `Send 1 to ${MAX_PER_CALL} entries at a time.`);
    const rows = list.map((e) => ({ id: entryId(e.id), nonce: base64(e.nonce, 'entry', 24), ct: base64(e.ct, 'entry', 0, MAX_BOX) }));
    // The room left and the account itself are checked inside the write: several calls at once
    // can't overfill an account, and nothing is stored for one that was just deleted.
    const done = await env.DB.prepare(
      `INSERT INTO entries (account_id, id, nonce, ct, size, created, updated)
       SELECT ?1, value ->> 'id', value ->> 'nonce', value ->> 'ct', length(value ->> 'ct'), ?2, ?2 FROM json_each(?3)
       WHERE EXISTS (SELECT 1 FROM accounts WHERE id = ?1)
         AND (SELECT COUNT(*) FROM entries WHERE account_id = ?1)
           - (SELECT COUNT(*) FROM entries WHERE account_id = ?1 AND id IN (SELECT value ->> 'id' FROM json_each(?3)))
           + (SELECT COUNT(DISTINCT value ->> 'id') FROM json_each(?3)) <= ?4
       ON CONFLICT (account_id, id) DO UPDATE SET nonce = excluded.nonce, ct = excluded.ct, size = excluded.size, updated = excluded.updated`,
    )
      .bind(id, now(), JSON.stringify(rows), MAX_ENTRIES)
      .run();
    if (!done.meta.changes) throw new Fail(413, `VanityCloud holds up to ${MAX_ENTRIES.toLocaleString('en-US')} keys per account, and this one is full.`);
    return { stored: rows.length };
  },

  async 'entries/delete'(b, env, req) {
    const id = await account(req, env);
    const ids = Array.isArray(b.ids) ? b.ids.map(entryId) : [];
    if (!ids.length || ids.length > MAX_PER_CALL) throw new Fail(400, `Send 1 to ${MAX_PER_CALL} ids at a time.`);
    const done = await env.DB.prepare('DELETE FROM entries WHERE account_id = ? AND id IN (SELECT value FROM json_each(?))')
      .bind(id, JSON.stringify(ids))
      .run();
    return { deleted: done.meta.changes };
  },

  // A graphics card's measured speed, sent by a user who chose to share it from the app's Engine
  // window. No account and no session: a row says which card and driver ran how fast under
  // which app version, and nothing about who sent it. The sender's address is not stored.
  async speed(b, env) {
    if (JSON.stringify(b).length > 600) throw new Fail(413, 'Too much data in one request.');
    const text = (v: unknown, name: string, max: number) => {
      if (typeof v !== 'string' || v.length < 1 || v.length > max || !/^[ -~]+$/.test(v)) throw new Fail(400, `Bad ${name}.`);
      return v.trim();
    };
    const rate = (v: unknown, name: string, min: number) => {
      if (!Number.isInteger(v) || (v as number) < min || (v as number) > 100_000_000_000) throw new Fail(400, `Bad ${name}.`);
      return v as number;
    };
    if (b.choice !== 'stock' && b.choice !== 'reg128') throw new Fail(400, 'Bad choice.');
    const card = [now(), text(b.card, 'card', 80), text(b.driver, 'driver', 40), text(b.app, 'app version', 24), b.choice];
    const benchmark = 'benchmark_version' in b || 'benchmark_rate' in b;
    // `run`: the app's random number for one benchmark, from 0.4.3 on. An app that got no answer
    // sends the same run again, and it is stored once. 0.4.2 sends none.
    const run = 'run' in b ? b.run : null;
    if (benchmark && (b.benchmark_version !== 1 || Object.keys(b).length !== (run === null ? 6 : 7))) throw new Fail(400, 'Bad benchmark format.');
    if (run !== null && (typeof run !== 'string' || !/^[0-9a-f]{32}$/.test(run))) throw new Fail(400, 'Bad run.');
    const row = benchmark
      ? [...card, 1, rate(b.benchmark_rate, 'benchmark speed', 10_000), run]
      : [...card, rate(b.stock_rate, 'speed', 10_000), rate(b.alt_rate, 'speed', 0), rate(b.best_rate, 'speed', 0)];
    const today = await env.DB.prepare(
      `SELECT (SELECT COUNT(*) FROM speeds WHERE at > ?1) + (SELECT COUNT(*) FROM speed_benchmarks WHERE at > ?1) AS n,
              EXISTS (SELECT 1 FROM speed_benchmarks WHERE run = ?2) AS again`
    ).bind(now() - 86_400, run).first<{ n: number; again: number }>();
    // Asked before the day's limit: a result that is in already gets its yes on a full day too.
    if (today?.again) return { ok: true };
    if ((today?.n ?? 0) >= SPEEDS_A_DAY) throw new Fail(429, 'Enough results for today, thank you. Try again tomorrow.');
    const insert = benchmark
      ? 'INSERT INTO speed_benchmarks (at, card, driver, app, choice, benchmark_version, benchmark_rate, run) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (run) DO NOTHING'
      : 'INSERT INTO speeds (at, card, driver, app, choice, stock_rate, alt_rate, best_rate) VALUES (?, ?, ?, ?, ?, ?, ?, ?)';
    await env.DB.prepare(insert).bind(...row).run();
    return { ok: true };
  },
};

function entryId(v: unknown): string {
  if (typeof v !== 'string' || !/^[0-9a-f]{16}$/.test(v)) throw new Fail(400, 'Bad entry id.');
  return v;
}

/**
 * The account, if the caller proves they hold its recovery key. No lock on wrong tries here: the
 * key is 160 random bits, which nobody guesses, and a lock would only let a stranger keep the
 * owner out of the one door left to them. The limit per network still applies.
 */
async function byRecovery(b: Body, env: Env): Promise<Account> {
  const user = username(b.username);
  const hash = await sha256(base64(b.recovery_auth, 'recovery key', 32));
  const row = await find(env, user);
  if (!row || !same(hash, row.recovery_hash)) throw new Fail(401, 'That username and recovery key do not belong together.');
  return row;
}

/** Stops unless `authKey` is the account's current one. Returns its hash. Wrong tries are counted. */
async function proven(env: Env, id: string, authKey: unknown): Promise<string> {
  const hash = await sha256(base64(authKey, 'key', 32));
  const tries = await counter(env, 'proof', id);
  await gate(env, tries);
  const row = await env.DB.prepare('SELECT auth_hash FROM accounts WHERE id = ?').bind(id).first<{ auth_hash: string }>();
  if (!row || !same(hash, row.auth_hash)) {
    await strike(env, tries);
    throw new Fail(403, 'Wrong password.');
  }
  await pardon(env, tries);
  return hash;
}

/**
 * New salt, new sign-in proof and the vault key wrapped again, all in one step. Ends every
 * session. It only happens if the account still has the proof the caller was checked against
 * (`column` = `was`), so of two changes at once, one wins whole. Returns the new proof's hash.
 */
async function setPassword(env: Env, id: string, b: Body, column: 'auth_hash' | 'recovery_hash', was: string): Promise<string> {
  const hash = await sha256(base64(b.auth_key, 'key', 32));
  const [done] = (await env.DB.batch([
    env.DB.prepare(`UPDATE accounts SET salt = ?, kdf = ?, auth_hash = ?, wrapped_key = ? WHERE id = ? AND ${column} = ?`)
      .bind(base64(b.salt, 'salt', 16), kdf(b.kdf), hash, wrapped(b.wrapped_key, 'wrapped key'), id, was),
    env.DB.prepare('DELETE FROM sessions WHERE account_id = ?1 AND EXISTS (SELECT 1 FROM accounts WHERE id = ?1 AND auth_hash = ?2)').bind(id, hash),
  ])) as { meta: { changes: number } }[];
  if (!done.meta.changes) throw new Fail(403, 'The password was changed from another PC just now. Sign in again.');
  return hash;
}

// The calls anyone can make without being signed in get the stricter limit: 30 a minute.
const SIGN_IN = new Set(['prelogin', 'register', 'login', 'recover/start', 'recover/finish', 'speed']);

async function handle(req: Request, env: Env): Promise<Response> {
  const path = new URL(req.url).pathname;
  if (req.method === 'GET' && path === '/v1/health') return json(200, { ok: true });
  const call = path.startsWith('/v1/') ? path.slice(4) : '';
  if (req.method !== 'POST' || !Object.hasOwn(calls, call)) throw new Fail(404, 'Not found.');
  await limit(req, SIGN_IN.has(call) ? env.RL_AUTH : env.RL_API, SIGN_IN.has(call) ? 'auth' : 'api');
  if (Number(req.headers.get('content-length') ?? 0) > MAX_BODY) throw new Fail(413, 'Too much data in one request.');
  const text = await req.text();
  if (text.length > MAX_BODY) throw new Fail(413, 'Too much data in one request.');
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    throw new Fail(400, 'Bad request.');
  }
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new Fail(400, 'Bad request.');
  return json(200, await calls[call](body as Body, env, req));
}

/**
 * The daily cleanup: accounts nobody has signed in to for 24 months go, with their keys and
 * sessions. So do sessions that have ended and counters of wrong tries a day old.
 */
async function sweep(env: Env) {
  const old = 'SELECT id FROM accounts WHERE last_seen < ?';
  const cutoff = now() - UNUSED_SECONDS;
  await env.DB.batch([
    env.DB.prepare(`DELETE FROM entries WHERE account_id IN (${old})`).bind(cutoff),
    env.DB.prepare(`DELETE FROM sessions WHERE account_id IN (${old})`).bind(cutoff),
    env.DB.prepare('DELETE FROM accounts WHERE last_seen < ?').bind(cutoff),
    env.DB.prepare('DELETE FROM sessions WHERE expires < ?').bind(now()),
    env.DB.prepare('DELETE FROM throttle WHERE updated < ?').bind(now() - 86_400),
  ]);
}

export default {
  async scheduled(_event: unknown, env: Env): Promise<void> {
    await sweep(env);
  },

  async fetch(req: Request, env: Env): Promise<Response> {
    try {
      return await handle(req, env);
    } catch (e) {
      if (e instanceof Fail) return json(e.status, { error: e.message });
      return json(500, { error: 'The backup server had a problem. Try again in a moment.' });
    }
  },
};
