// The UI's only door to the Rust core. A private key crosses it in one case only:
// when the user asks to see or export one. Otherwise the UI gets addresses, progress and status.
import { Channel, invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import { getCurrentWindow } from '@tauri-apps/api/window';
import { getVersion } from '@tauri-apps/api/app';
import type { GpuProfile } from './prefs';

// `vaultError` is empty unless writing waiting finds to the vault file just failed.
// `hunt` is the number the window gave the hunt: a late word from an earlier hunt is not about this one.
// rate is the core's smoothed readout. focusRates compares focused and unfocused time in this hunt.
export type Tick = { hunt: number; tried: number; rate: number; focusRates: [number, number]; elapsedMs: number; gpu: boolean; vaultError: string };
export type Entry = { address: string; prefixLen: number; suffixLen: number; tries: number; at: number };
// `finds` counts the hunt list finds so far in the running hunt.
// `waiting`: not in the vault file yet, but held, and written at the next chance. `listMean`: the
// average tries between list finds from here on, since found words are not looked for again.
export type Hit = Entry & { hunt: number; saved: boolean; waiting: boolean; error: string; finds: number; listMean: number };
// A zero means that part is not in play: `mean` is for the main pattern, `listMean` for the hunt list.
// `soon` is how many list finds to expect in the first `soonTries` keys of the hunt.
export type Estimate = { mean: number; words: number; listMean: number; soon: number };
// The graphics card: 'starting' while it is set up and checked, 'restarting' while that is done again after its driver failed, 'ready' when hunts use it, 'none' when this PC hunts on the processor.
// `note` is a few words about the card's tuning ("tuned +18%"), or empty. `tuning` is true while the engine is finding the card's fastest build.
// `measuring` is the part where the window's focus matters. `background`: it has waited two minutes for that and carries on without.
// `driver` is the card's driver version, `vendor` its maker, and `changed` says what is new since the card was last timed on this PC.
// `build` is the build it hunts with right now, which is not always the remembered fastest one ('' without a card).
// `fault` says why a card that worked is out of use until the app restarts: a 'wrong' answer, or a 'driver' that kept failing.
export type Card = { state: 'starting' | 'restarting' | 'ready' | 'none'; name: string; note: string; tuning: boolean; measuring?: boolean; background?: boolean; driver: string; vendor: '' | 'nvidia' | 'amd' | 'intel'; changed: '' | 'driver' | 'card'; build: '' | 'stock' | 'reg128'; fault?: '' | 'wrong' | 'driver' };
export type BenchmarkEvent =
  | { phase: 'warmup' | 'measuring'; remaining: number }
  | { phase: 'done'; rate: number }
  | { phase: 'failed'; message: string };
// What became of a score the user chose to share. 'unsent' is certain. 'unconfirmed': it was sent
// and the answer got lost, so it may be stored. Sending the same score again never stores it twice.
export type Shared = { outcome: 'sent' } | { outcome: 'unsent' | 'unconfirmed'; message: string };
// `cpu` is the processor's own name for itself.
export type About = { threads: number; cpu: string; card: Card };
// One card's timing, as kept in tune.json next to the vault file. Speeds are keys per second; `at` is seconds since 1970.
export type Tuned = {
  card: string;
  driver: string;
  app: string;
  choice: 'stock' | 'reg128';
  stock_rate: number;
  alt_rate: number;
  best_rate: number;
  benchmark_rate?: number | null;
  at: number;
  problem: string;
  shared: '' | 'yes' | 'no' | 'unsure';
  redo: boolean;
};
export type EngineDetails = { cpu: string; threads: number; card: Card; tuned: Tuned | null };
export type Status = 'none' | 'locked' | 'open';
// What opening the vault found: 'older' (an older save of the file than this PC last saw) and
// 'changed' (not the list of keys the app last saved) are warnings to accept or lock again, and so
// is 'damaged' (some keys in the file can't be read; the others opened).
export type Opened = 'open' | 'older' | 'changed' | 'damaged';
export type Strength = { score: number; ok: boolean; hint: string };
// `remembered`: the VanityCloud account this vault knows it has ('' for none), signed in or not.
// `marked`: false for an account remembered before 0.4.0, whose next sign-in takes the vault password once.
export type BackupStatus = { signedIn: boolean; username: string; remembered: string; marked: boolean };
// `unreadable` counts boxes from the server that this account's key does not open or that failed a check.
export type BackupListing = { entries: Entry[]; unreadable: number };
// A request the core holds until the user says Send: `raw` is the exact text it will send.
// `part` of `parts`: which batch of a big upload or removal this is (0 of 0 when it is not one).
export type NetAsk = { id: number; path: string; url: string; userAgent: string; signedIn: boolean; raw: string; part: number; parts: number };

const inTauri = '__TAURI_INTERNALS__' in window;

function sub<T>(name: string, cb: (p: T) => void): () => void {
  let un = () => {};
  let dead = false;
  listen<T>(name, (e) => cb(e.payload)).then((u) => (dead ? u() : (un = u)));
  return () => {
    dead = true;
    un();
  };
}

// The browser preview's stand-ins for the card and its timing.
const previewCard: Card = { state: 'ready', name: 'Preview card (no real keys)', note: 'tuned +4%', tuning: false, driver: '600.00', vendor: 'nvidia', changed: '', build: 'reg128' };
const previewTuned: Tuned = { card: previewCard.name, driver: '600.00', app: '0.0.0', choice: 'reg128', stock_rate: 137.3e6, alt_rate: 143.0e6, best_rate: 142.9e6, at: 1796900000, problem: '', shared: '', redo: false };

// The film in local/video drives the stand-in through two hooks, in the browser preview only:
// `__card` patches the card as the window sees it (to show a tuning run), `__findNow` ends the hunt.
// For the interface checks: `__tuned` patches the card's timing, `__loseShare` loses the answer to the next shared speed.
const aboutCbs = new Set<(a: About) => void>();
if (import.meta.env.DEV && !inTauri)
  (window as unknown as Record<string, unknown>).__card = (patch: Partial<Card>) => {
    Object.assign(previewCard, patch);
    aboutCbs.forEach((cb) => cb({ threads: 15, cpu: 'Preview Processor 9000', card: { ...previewCard } }));
  };
if (import.meta.env.DEV && !inTauri)
  (window as unknown as Record<string, unknown>).__tuned = (patch: Partial<Tuned>) => void Object.assign(previewTuned, patch);

const real = {
  about: () => invoke<About>('about'),
  engineDetails: () => invoke<EngineDetails>('engine_details'),
  engineSetProfile: (profile: GpuProfile) => invoke<void>('engine_set_profile', { profile }),
  engineRetune: () => invoke<void>('engine_retune'),
  engineBenchmark: (cb: (event: BenchmarkEvent) => void) => {
    const progress = new Channel<BenchmarkEvent>();
    progress.onmessage = cb;
    return invoke<void>('engine_benchmark', { progress });
  },
  engineCancelBenchmark: () => invoke<void>('engine_cancel_benchmark'),
  // Opens the Send window with the exact message. "Don't send" there comes back as 'unsent'.
  engineShare: () => invoke<Shared>('engine_share'),
  // The answer to "share this card's speed?" is no. Nothing is sent.
  engineKeepPrivate: () => invoke<void>('engine_keep_private'),
  onAbout: (cb: (a: About) => void) => sub('engine-about', cb),
  estimate: (start: string, end: string, anyCase: boolean, list: string, soonTries: number) =>
    invoke<Estimate>('hunt_estimate', { start, end, anyCase, list, soonTries }),
  start: (hunt: number, start: string, end: string, anyCase: boolean, list: string) =>
    invoke<Estimate>('hunt_start', { hunt, start, end, anyCase, list }),
  stop: () => invoke<void>('hunt_stop'),
  onTick: (cb: (t: Tick) => void) => sub('hunt-tick', cb),
  // The main pattern was found, which ends the hunt.
  onHit: (cb: (h: Hit) => void) => sub('hunt-hit', cb),
  // A hunt list word was found; the hunt carries on.
  onFind: (cb: (h: Hit) => void) => sub('hunt-find', cb),
  // A hunt with only a list has found every word.
  onEnd: (cb: (e: { hunt: number; finds: number }) => void) => sub('hunt-end', cb),
  // The hunt is over, however it ended: also when it was stopped from the lock screen or by a lock.
  onOver: (cb: (hunt: number) => void) => sub('hunt-over', cb),

  status: () => invoke<Status>('vault_status'),
  // `beside`: the username a VanityCloud password goes with, so a password made from it rates as weak.
  passwordCheck: (password: string, beside = '') => invoke<Strength>('password_check', { password, beside }),
  create: (password: string) => invoke<string>('vault_create', { password }),
  unlock: (password: string) => invoke<Opened>('vault_unlock', { password }),
  recover: (recoveryKey: string, password: string) => invoke<Opened>('vault_recover', { recoveryKey, password }),
  // For a vault nobody can open any more: moves its file aside, whole, and returns where it is now.
  vaultSetAside: () => invoke<string>('vault_set_aside'),
  // "Open anyway", after a warning.
  vaultAccept: () => invoke<void>('vault_accept'),
  // "Delete everything": check the vault password first, delete the vault file last.
  // A new recovery key in place of the old one, shown once.
  renewRecovery: (password: string) => invoke<string>('vault_renew_recovery', { password }),
  vaultCheck: (password: string) => invoke<void>('vault_check', { password }),
  vaultDestroy: (password: string) => invoke<void>('vault_destroy', { password }),
  lock: () => invoke<void>('vault_lock'),
  // The idle lock is the core's: the window reports clicks and keys, and hears when it locked.
  touch: () => invoke<void>('engine_touch'),
  // `why` is empty, or something the user should read: a write that failed, a hunt that had to stop.
  onLocked: (cb: (why: string) => void) => sub<string>('vault-locked', (why) => cb(why || '')),
  // The idle lock could not lock: the vault file can't be written, and the vault stays open.
  onLockFailed: (cb: (why: string) => void) => sub<string>('vault-lock-failed', (why) => cb(why || '')),
  // The window was asked to close while keys exist only in memory; `closeAnyway` closes it all the same.
  onCloseBlocked: (cb: (why: string) => void) => sub<string>('close-blocked', (why) => cb(why || '')),
  // `why` is "key" when a recovery key is on screen that nobody has said they saved (`keyOnScreen`).
  closeAnyway: (why: string) => invoke<void>('close_anyway', { why }),
  keyOnScreen: (on: boolean) => invoke<void>('key_on_screen', { on }),
  list: () => invoke<Entry[]>('vault_list'),
  // Showing, copying or saving a secret key asks for the vault password again, checked in the core.
  secret: (address: string, password: string) => invoke<string>('vault_secret', { address, password }),
  // Straight from the vault to the clipboard: the key never passes through the window.
  copySecret: (address: string, password: string) => invoke<void>('vault_copy_secret', { address, password }),
  exportFile: (address: string, password: string) => invoke<string>('vault_export', { address, password }),
  // Deletes keys from the vault on this PC; returns how many went.
  // Deleting a key takes the vault password, checked in the core, like showing one.
  /** `backedUp`: the keys the user was told have a copy in VanityCloud. The core checks that now. */
  /** Opens the website or the maker's X page in the default browser. The addresses are fixed in the core. */
  openPage: (page: 'site' | 'x') => invoke<void>('open_page', { page }),
  remove: (addresses: string[], password: string, backedUp: string[]) => invoke<number>('vault_delete', { addresses, password, backedUp }),

  // The online backup. Passwords go to the core, which locks everything before it is sent.
  backupStatus: () => invoke<BackupStatus>('backup_status'),
  // Returns the recovery key, which is shown once.
  // Tying an account to this vault takes the vault password too: making one, forgetting one, and
  // signing in to another account than the vault remembers (there it may be left empty).
  backupRegister: (username: string, password: string, vaultPassword: string) =>
    invoke<string>('backup_register', { username, password, vaultPassword }),
  // Returns a recovery key only when the account was made here a moment ago and its key was never
  // shown, because the server's answer got lost.
  backupLogin: (username: string, password: string, vaultPassword: string) =>
    invoke<string | null>('backup_login', { username, password, vaultPassword }),
  backupRecover: (username: string, recoveryKey: string, password: string, vaultPassword: string) =>
    invoke<void>('backup_recover', { username, recoveryKey, password, vaultPassword }),
  backupLogout: () => invoke<void>('backup_logout'),
  // Forgets the remembered account on this PC, for when it no longer exists. Nothing is sent.
  backupForget: (vaultPassword: string) => invoke<void>('backup_forget', { vaultPassword }),
  backupList: () => invoke<BackupListing>('backup_list'),
  backupUpload: (addresses: string[]) => invoke<number>('backup_upload', { addresses }),
  // Backs up whatever the vault has that the backup doesn't (for automatic backup of new finds).
  backupUploadNew: () => invoke<number>('backup_upload_new'),
  backupRestore: (addresses: string[]) => invoke<number>('backup_restore', { addresses }),
  backupRemove: (addresses: string[], password: string) => invoke<number>('backup_remove', { addresses, password }),
  backupPassword: (current: string, password: string) => invoke<void>('backup_password', { current, password }),
  backupRenewRecovery: (password: string) => invoke<string>('backup_renew_recovery', { password }),
  backupDeleteAccount: (password: string) => invoke<void>('backup_delete_account', { password }),
  // Nothing goes online until the user answers. `trust`: don't ask again until the vault locks.
  onNetAsk: (cb: (a: NetAsk) => void) => sub('net-ask', cb),
  onNetDismiss: (cb: (id: number) => void) => sub<number>('net-dismiss', cb),
  netAnswer: (id: number, ok: boolean, trust: boolean) => invoke<void>('net_answer', { id, ok, trust }),
  // A secret to the clipboard, kept out of Windows clipboard history and cleared after 30 seconds.
  copyPrivate: (text: string) => invoke<void>('copy_private', { text }),
};

// Browser-only stand-in so the UI can be worked on with `npm run dev`.
// It makes nothing real: the addresses are random characters and nothing is stored.
function mock(): typeof real {
  const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  const ticks = new Set<(t: Tick) => void>();
  const hitCbs = new Set<(h: Hit) => void>();
  const findCbs = new Set<(h: Hit) => void>();
  const overCbs = new Set<(hunt: number) => void>();
  let huntId = 0;
  let entries: Entry[] = [];
  let remote: Entry[] = [];
  let user = '';
  let remembered = '';
  let status: Status = 'none';
  // The stand-in for the core's asking wire: the same questions, with made-up values.
  const askCbs = new Set<(a: NetAsk) => void>();
  const dismissCbs = new Set<(id: number) => void>();
  const answers = new Map<number, (ok: boolean) => void>();
  let asked = 0;
  let trusted = false;
  const fake = (n: number) => btoa(String.fromCharCode(...Array.from({ length: n }, () => Math.floor(Math.random() * 256))));
  const ask = async (path: string, body: Record<string, unknown>, signedIn = false, part = 0, parts = 0) => {
    if (trusted && path !== 'speed') return;
    const id = ++asked;
    const ok = await new Promise<boolean>((r) => {
      const timer = window.setTimeout(() => {
        answers.delete(id);
        dismissCbs.forEach((cb) => cb(id));
        r(false);
      }, 600_000);
      answers.set(id, (ok) => {
        clearTimeout(timer);
        r(ok);
      });
      askCbs.forEach((cb) =>
        cb({ id, path, url: `https://api.vanityvault.no/v1/${path}`, userAgent: 'VanityVault/preview', signedIn, raw: JSON.stringify(body), part, parts }),
      );
    });
    if (!ok) throw 'Cancelled. Nothing was sent.';
  };
  // As the core: up to 200 keys per request, each batch asked on its own. The batches before a
  // "Don't send" stay stored.
  const putBatched = async (add: Entry[]) => {
    const parts = Math.ceil(add.length / 200);
    for (let i = 0; i < parts; i++) {
      const chunk = add.slice(i * 200, i * 200 + 200);
      if (remote.length + chunk.filter((e) => !remote.some((r) => r.address === e.address)).length > 1000)
        throw 'VanityCloud holds up to 1,000 keys per account, and this one is full.';
      await ask('entries/put', { entries: chunk.map(() => ({ id: fake(8), ...box() })) }, true, parts > 1 ? i + 1 : 0, parts > 1 ? parts : 0);
      remote = [...chunk.filter((e) => !remote.some((r) => r.address === e.address)), ...remote];
    }
    return add.length;
  };
  const box = () => ({ nonce: fake(24), ct: fake(48) });
  let timer = 0;
  let ready = false;
  let profile: GpuProfile = 'desktop';
  let stopBenchmark: ((message: string) => void) | null = null;
  let freshRate = 0;
  const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));
  const est = (s: string, e: string, list: string, soonTries = 0): Estimate => {
    const words = list.split(/[\s,;]+/).filter(Boolean);
    if (!s && !e && !words.length) throw 'Type at least one character.';
    for (const c of s + e + words.join('')) if (!B58.includes(c)) throw `"${c}" can't appear in a Solana address.`;
    const mean = s || e ? Math.pow(58, e.length) * (s ? 999.3 * Math.pow(58, s.length - 1) : 1) : 0;
    const p = words.reduce((sum, w) => sum + Math.pow(58, -w.length), 0);
    const soon = words.reduce((sum, w) => sum + (1 - Math.exp(-soonTries / Math.pow(58, w.length))) + (1 - Math.exp(-soonTries / (17.2 * Math.pow(58, w.length)))), 0);
    return { mean, words: words.length, listMean: p ? 1 / p : 0, soon };
  };
  const strength = (p: string): Strength => {
    const score = Math.min(4, Math.floor(p.length / 5));
    return { score, ok: score >= 4, hint: score < 4 && p ? 'Short passwords are easy to guess.' : '' };
  };
  return {
    about: async () => ({ threads: 15, cpu: 'Preview Processor 9000', card: { state: 'starting', name: '', note: '', tuning: false, driver: '', vendor: '', changed: '', build: '' } }),
    engineDetails: async () => ({ cpu: 'Preview Processor 9000', threads: 15, card: { ...previewCard }, tuned: { ...previewTuned } }),
    engineSetProfile: async (next) => { profile = next; },
    engineRetune: async () => void (previewTuned.redo = true),
    engineBenchmark: async (cb) => {
      if (stopBenchmark) throw 'A benchmark is already running.';
      freshRate = 0;
      let left = 20;
      const blur = () => stopBenchmark?.('VanityVault lost focus. This result was discarded. Keep this window in front and try again.');
      const done = () => {
        clearInterval(id);
        window.removeEventListener('blur', blur);
        stopBenchmark = null;
      };
      const report = () => cb(left > 15 ? { phase: 'warmup', remaining: left - 15 } : { phase: 'measuring', remaining: left });
      const id = window.setInterval(() => {
        if (--left > 0) return report();
        done();
        previewTuned.benchmark_rate = freshRate = 151_230_000;
        previewTuned.shared = 'no';
        cb({ phase: 'done', rate: freshRate });
      }, 1000);
      stopBenchmark = (message) => { done(); cb({ phase: 'failed', message }); };
      window.addEventListener('blur', blur);
      report();
    },
    engineCancelBenchmark: async () => {
      stopBenchmark?.('Benchmark cancelled. Nothing was sent.');
      freshRate = 0;
    },
    engineShare: async () => {
      if (!freshRate) throw 'Run a fresh benchmark first.';
      const hooks = window as unknown as Record<string, unknown>;
      const { app } = previewTuned;
      try {
        await ask('speed', { card: previewCard.name, driver: previewCard.driver, app, choice: previewCard.build, benchmark_version: 1, benchmark_rate: freshRate, run: '5f1d0c6ab2e94f7788d3410c9be27a60' });
        if (hooks.__loseShare) throw ((hooks.__loseShare = false), (previewTuned.shared = 'unsure'), 'No answer came back from the VanityCloud server. Check your internet connection.');
      } catch (e) {
        return { outcome: previewTuned.shared === 'unsure' ? 'unconfirmed' : 'unsent', message: String(e) };
      }
      freshRate = 0;
      previewTuned.shared = 'yes';
      return { outcome: 'sent' };
    },
    engineKeepPrivate: async () => {
      freshRate = 0;
      previewTuned.shared = 'no';
    },
    onAbout: (cb) => {
      aboutCbs.add(cb);
      const id = setTimeout(() => ((ready = true), cb({ threads: 15, cpu: 'Preview Processor 9000', card: { ...previewCard } })), 12000);
      return () => (clearTimeout(id), aboutCbs.delete(cb));
    },
    estimate: async (s, e, _c, list, soonTries) => est(s, e, list, soonTries),
    start: async (hunt, s, e, _c, list) => {
      const numbers = est(s, e, list);
      const mean = numbers.mean || Infinity;
      const words = list.split(/[\s,;]+/).filter(Boolean);
      let finds = 0;
      let beat = 0;
      clearInterval(timer);
      huntId = hunt;
      let tried = 0;
      const t0 = performance.now();
      let shown = 0;
      let refreshed = t0;
      let goal = -Math.log(1 - Math.random()) * mean;
      (window as unknown as Record<string, unknown>).__findNow = () => (goal = 0);
      timer = window.setInterval(() => {
        const rate = ready ? (profile === 'maximum' ? 149e6 : 143e6) + (Math.random() - 0.5) * 3e6 : 1.02e6 + (Math.random() - 0.5) * 6e4;
        tried += rate / 4;
        // Every couple of seconds the preview pretends a list word was found.
        if (words.length && ++beat % 7 === 0) {
          const w = words[finds % words.length];
          let mid = '';
          for (let i = 0; i < 44 - w.length; i++) mid += B58[(Math.random() * 58) | 0];
          const entry = { address: mid + w, prefixLen: 0, suffixLen: w.length, tries: Math.round(tried), at: Date.now() };
          entries = [entry, ...entries];
          finds++;
          findCbs.forEach((cb) => cb({ ...entry, hunt, saved: true, waiting: false, error: '', finds, listMean: numbers.listMean }));
        }
        const now = performance.now();
        if (now - refreshed >= 1000) {
          shown = rate;
          refreshed = now;
        }
        if (tried < goal) return ticks.forEach((cb) => cb({ hunt, tried, rate: shown, focusRates: [0, 0], elapsedMs: now - t0, gpu: ready, vaultError: '' }));
        clearInterval(timer);
        let mid = '';
        for (let i = 0; i < 43 - s.length - e.length; i++) mid += B58[(Math.random() * 58) | 0];
        const entry = { address: s + mid + e, prefixLen: s.length, suffixLen: e.length, tries: Math.round(tried), at: Date.now() };
        entries = [entry, ...entries];
        hitCbs.forEach((cb) => cb({ ...entry, hunt, saved: true, waiting: false, error: '', finds, listMean: numbers.listMean }));
        overCbs.forEach((cb) => cb(hunt));
      }, 250);
      return numbers;
    },
    stop: async () => {
      clearInterval(timer);
      overCbs.forEach((cb) => cb(huntId));
    },
    onTick: (cb) => (ticks.add(cb), () => ticks.delete(cb)),
    onHit: (cb) => (hitCbs.add(cb), () => hitCbs.delete(cb)),
    onFind: (cb) => (findCbs.add(cb), () => findCbs.delete(cb)),
    onEnd: () => () => {},
    onOver: (cb) => (overCbs.add(cb), () => overCbs.delete(cb)),

    status: async () => status,
    passwordCheck: async (p) => strength(p),
    create: async (p) => {
      await pause(900);
      if (!strength(p).ok) throw 'That password is too easy to guess. Use a longer phrase.';
      status = 'open';
      return 'K7QM-2XWD-PREV-IEW0-NLY4-NOTA-REAL-KEY7';
    },
    unlock: async (p) => {
      await pause(900);
      // The preview shows the warnings for the passwords "older", "changed" and "damaged".
      if (p === 'older' || p === 'changed' || p === 'damaged') return p;
      if (p !== 'preview') throw 'Wrong password.';
      status = 'open';
      return 'open';
    },
    recover: async () => {
      await pause(900);
      status = 'open';
      return 'open';
    },
    vaultAccept: async () => {
      status = 'open';
    },
    touch: async () => {},
    onLocked: () => () => {},
    onLockFailed: () => () => {},
    onCloseBlocked: () => () => {},
    closeAnyway: async () => {},
    keyOnScreen: async () => {},
    vaultSetAside: async () => {
      status = 'none';
      return 'C:\\Users\\you\\AppData\\Local\\io.vanityvault.app\\vault.set-aside-1796900000000.json';
    },
    // Like the real core: locking leaves a running hunt alone.
    lock: async () => {
      status = 'locked';
      user = '';
      trusted = false;
      for (const [id, answer] of answers) {
        dismissCbs.forEach((cb) => cb(id));
        answer(false);
      }
      answers.clear();
    },
    list: async () => entries,
    secret: async (_a, p) => {
      await pause(600);
      if (!p) throw 'Wrong vault password.';
      return 'PreviewOnly' + 'x'.repeat(76);
    },
    copySecret: async (_a, p) => {
      await pause(600);
      if (!p) throw 'Wrong vault password.';
      await navigator.clipboard.writeText('PreviewOnly' + 'x'.repeat(76));
    },
    exportFile: async (a, p) => {
      await pause(600);
      if (!p) throw 'Wrong vault password.';
      return `C:\\Users\\you\\Downloads\\${a}.json`;
    },
    openPage: async () => {},
    remove: async (as, p) => {
      if (!p) throw 'Wrong vault password.';
      const n = entries.length;
      entries = entries.filter((e) => !as.includes(e.address));
      return n - entries.length;
    },

    backupStatus: async () => ({ signedIn: !!user, username: user, remembered, marked: true }),
    backupRegister: async (u, p) => {
      await pause(900);
      if (!strength(p).ok) throw 'That password is too easy to guess. Use a longer phrase.';
      if (u.includes('@')) throw "Make up a username instead of using your email address. We don't want to know it.";
      if (u.trim().length < 6) throw 'Usernames have 6 to 32 letters, digits, dots, dashes or underscores.';
      const n = u.trim().toLowerCase();
      if (remembered) throw `This vault already has a VanityCloud account: ${remembered}. Sign in to it, or use its VanityCloud recovery key.`;
      await ask('register', { account_id: 'e845b209b15a56c46191b43614eee051', username: n, salt: fake(16), kdf: { m_kib: 262144, t: 3, p: 1 }, auth_key: fake(32), wrapped_key: box(), recovery_auth: fake(32), wrapped_key_recovery: box() });
      user = remembered = n;
      remote = [];
      return 'B4CK-UP2X-PREV-IEW0-NLY4-NOTA-REAL-KEY7';
    },
    backupLogin: async (u, p) => {
      await pause(900);
      await ask('prelogin', { username: u.trim().toLowerCase() });
      await ask('login', { username: u.trim().toLowerCase(), auth_key: fake(32) });
      if (p !== 'preview') throw 'Wrong username or password.';
      user = remembered = u.trim().toLowerCase();
      return null;
    },
    backupRecover: async (u) => {
      await pause(900);
      user = remembered = u.trim().toLowerCase();
    },
    backupLogout: async () => {
      user = '';
    },
    backupForget: async () => {
      remembered = '';
    },
    backupList: async () => (await pause(300), { entries: remote, unreadable: 0 }),
    backupUpload: async (as) => {
      await pause(300);
      return putBatched(entries.filter((e) => as.includes(e.address)));
    },
    backupUploadNew: async () => {
      const add = entries.filter((e) => !remote.some((r) => r.address === e.address));
      return add.length ? putBatched(add) : 0;
    },
    backupRestore: async (as) => {
      const add = remote.filter((r) => as.includes(r.address) && !entries.some((e) => e.address === r.address));
      entries = [...add, ...entries];
      return add.length;
    },
    backupRemove: async (as, p) => {
      if (!p) throw 'Wrong vault password.';
      remote = remote.filter((r) => !as.includes(r.address));
      return as.length;
    },
    backupPassword: async () => {
      await pause(900);
    },
    backupRenewRecovery: async (p) => {
      await pause(600);
      await ask('recovery', { auth_key: fake(32), recovery_auth: fake(32), wrapped_key_recovery: box() });
      if (!p) throw 'Wrong password.';
      return 'B4CK-UP2X-PREV-IEW0-NEWK-EYNO-TARE-ALK8';
    },
    renewRecovery: async (p) => {
      await pause(600);
      if (p === 'wrong') throw 'Wrong vault password.';
      return 'PREV-IEW0-NEWV-AULT-KEYN-OTAR-EALK-EY99';
    },
    backupDeleteAccount: async () => {
      await pause(600);
      user = remembered = '';
      remote = [];
    },
    copyPrivate: (text) => navigator.clipboard.writeText(text),
    vaultCheck: async () => {
      await pause(400);
    },
    vaultDestroy: async () => {
      await pause(300);
      entries = [];
      remote = [];
      user = '';
      status = 'none';
    },
    onNetAsk: (cb) => (askCbs.add(cb), () => askCbs.delete(cb)),
    onNetDismiss: (cb) => (dismissCbs.add(cb), () => dismissCbs.delete(cb)),
    netAnswer: async (id, ok, trust) => {
      if (ok && trust && answers.has(id)) trusted = true;
      answers.get(id)?.(ok);
      answers.delete(id);
    },
  };
}

// The stand-in is left out of the built app: there it could only ever hide a broken bridge.
export const engine = import.meta.env.DEV && !inTauri ? mock() : real;

export const appVersion = () => (inTauri ? getVersion() : Promise.resolve('preview'));

export const win = {
  minimize: () => inTauri && getCurrentWindow().minimize(),
  toggleMaximize: () => inTauri && getCurrentWindow().toggleMaximize(),
  close: () => inTauri && getCurrentWindow().close(),
};
