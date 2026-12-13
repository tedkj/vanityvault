//! The hunt and the commands the UI can call.
//!
//! Private keys never leave the core unless the user asks to reveal or export one: the UI only
//! receives addresses, counters and status. A hunt runs on the graphics card when one passed its
//! startup check (see `gpu.rs`), otherwise on the processor. Either way every key is built from
//! the operating system's random source, and every match is derived again on the CPU and checked
//! by a second route before it is kept.
//!
//! A hunt looks for the main pattern, for the words of the hunt list (see `list.rs`), or both.
//! Finding the main pattern ends the hunt. A hunt list find is kept and the hunt carries on.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use rand_core::{OsRng, RngCore};
use serde::Serialize;
use serde_json::json;
use tauri::{AppHandle, Emitter, Manager, State};
use zeroize::Zeroizing;

use crate::backup::SharedBackup;
use crate::gpu::{self, Gpu, Tuned};
use crate::list::{Packed, Words};
use crate::pattern::Pattern;
use crate::vault::{self, Entry, EntryView, Opened, Strength, Vault};
use crate::Held;

pub type SharedVault = Arc<Mutex<Vault>>;

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct Hit {
    #[serde(flatten)]
    entry: EntryView,
    /// False when the key could not be written to the vault file; `error` says why.
    saved: bool,
    error: String,
    /// Hunt list finds so far in this hunt.
    finds: u64,
}

/// What the UI shows before and during a hunt. A zero means that part is not in play.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Estimate {
    /// Average tries until the main pattern is found.
    mean: f64,
    /// Number of words in the hunt list, and the average tries between its finds.
    words: usize,
    list_mean: f64,
    /// How many list finds to expect in the first stretch of the hunt (`soon_tries` keys), so the
    /// UI can warn before a list of short words fills the vault.
    soon: f64,
}

/// The main pattern and the hunt list as typed. At least one of them must be there.
fn plan(start: &str, end: &str, any_case: bool, list: &str) -> Result<(Option<Pattern>, Option<Words>), String> {
    let words = Words::parse(list, any_case)?;
    let words = (words.len() > 0).then_some(words);
    if start.is_empty() && end.is_empty() && words.is_some() {
        return Ok((None, words));
    }
    Ok((Some(Pattern::parse(start, end, any_case)?), words))
}

fn estimate(pat: &Option<Pattern>, words: &Option<Words>, soon_tries: f64) -> Estimate {
    Estimate {
        mean: pat.as_ref().map_or(0.0, Pattern::mean_tries),
        words: words.as_ref().map_or(0, Words::len),
        list_mean: words.as_ref().map_or(0.0, Words::mean_tries),
        soon: words.as_ref().map_or(0.0, |w| w.soon(soon_tries)),
    }
}

/// The hunt list while a hunt runs. `version` goes up whenever a word is ticked off, which tells
/// the engines to pick up the new lookup table.
struct List {
    state: Mutex<(Words, Arc<Packed>)>,
    version: AtomicU64,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct Tick {
    tried: u64,
    rate: f64,
    elapsed_ms: u64,
    /// True while the graphics card is doing the work.
    gpu: bool,
    /// Empty unless writing waiting finds to the vault file just failed.
    vault_error: String,
}

/// The graphics card as the UI sees it: "starting" while it is being set up and checked,
/// "ready" when hunts will use it, "none" when this PC hunts on the processor.
#[derive(Clone, Default, Serialize)]
pub struct Card {
    state: &'static str,
    name: String,
    /// A few words about the card's tuning, or empty (see gpu.rs).
    note: String,
    /// True while the engine is finding the card's fastest build.
    tuning: bool,
    driver: String,
    /// "nvidia", "amd", "intel" or empty.
    vendor: &'static str,
    /// "driver" or "card" when that is new since the last timing on this PC, else empty.
    changed: &'static str,
}

#[derive(Clone, Serialize)]
pub struct About {
    threads: usize,
    /// The processor's own name for itself.
    cpu: String,
    card: Card,
}

fn about_now(card: Card) -> About {
    About { threads: threads(), cpu: cpu_name(), card }
}

/// The processor's name as it reports it, or empty.
fn cpu_name() -> String {
    #[cfg(target_arch = "x86_64")]
    {
        use std::arch::x86_64::__cpuid;
        #[allow(unused_unsafe)]
        let leaf = |n: u32| unsafe { __cpuid(n) };
        if leaf(0x8000_0000).eax >= 0x8000_0004 {
            let mut bytes = Vec::with_capacity(48);
            for n in 0x8000_0002u32..=0x8000_0004 {
                let r = leaf(n);
                for v in [r.eax, r.ebx, r.ecx, r.edx] {
                    bytes.extend_from_slice(&v.to_le_bytes());
                }
            }
            let text = String::from_utf8_lossy(&bytes).replace('\0', " ");
            return text.split_whitespace().collect::<Vec<_>>().join(" ");
        }
    }
    String::new()
}

/// What the Engine window shows.
#[derive(Serialize)]
pub struct Details {
    cpu: String,
    threads: usize,
    card: Card,
    tuned: Option<Tuned>,
}

/// Where the card's timing is remembered: next to the vault file.
fn tune_file(app: &AppHandle) -> Result<PathBuf, String> {
    app.path().app_local_data_dir().map(|d| d.join("tune.json")).map_err(|e| e.to_string())
}

pub struct Engine {
    run: Mutex<Option<Arc<AtomicBool>>>,
    gpu: Arc<Mutex<Option<Gpu>>>,
    card: Arc<Mutex<Card>>,
    /// The last click, key press or scroll the window reported.
    touched: Arc<Mutex<Instant>>,
    /// How many hunt threads are alive. A hunt that was told to stop is not over until this is
    /// zero: a thread may still be putting its last find away.
    busy: Arc<AtomicUsize>,
}

/// One live hunt thread, counted from before it starts until it has finished: in the engine's
/// count of every hunt's threads, and in its own hunt's count.
struct Working([Arc<AtomicUsize>; 2]);

impl Working {
    fn new(busy: &Arc<AtomicUsize>, own: &Arc<AtomicUsize>) -> Self {
        busy.fetch_add(1, Ordering::SeqCst);
        own.fetch_add(1, Ordering::SeqCst);
        Self([busy.clone(), own.clone()])
    }
}

impl Drop for Working {
    fn drop(&mut self) {
        for count in &self.0 {
            count.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

/// The vault locks itself after this long without a click or a key press in the window.
const IDLE: Duration = Duration::from_secs(15 * 60);

fn lock_due(open: bool, idle: Duration) -> bool {
    open && idle >= IDLE
}

/// Locks the vault, tells the window, and drops the backup session, which holds opened keys of
/// its own. A running hunt carries on under the locked vault: it keeps only a one-off key for
/// its new finds, which wait in the vault file until the next unlock (`Vault::lock_for_hunt`).
///
/// An error is something the user should read. Either the vault file could not be written and
/// the vault is still open, so that no key is lost (the idle lock tries again every few seconds),
/// or the vault is locked and a running hunt had to be stopped because it had nowhere to put its
/// finds. In the second case the error goes out with the `vault-locked` event too.
fn lock_all(app: &AppHandle) -> Result<(), String> {
    let engine = app.state::<Engine>();
    let ask = app.state::<crate::backup::SharedAsk>();
    let (locked, still_open) = {
        let shared = app.state::<SharedVault>();
        let mut vault = shared.held();
        let locked = if engine.hunting() { vault.lock_for_hunt() } else { vault.lock() };
        let still_open = vault.status() == "open";
        if !still_open {
            // A Send window that is waiting for an answer holds the backup: it is answered
            // "don't send", so the rest of the lock never waits behind it, and from here on
            // nothing more is asked or sent. Done under the vault lock, so an unlock that was
            // just finishing can't cross it.
            ask.close();
        }
        (locked, still_open)
    };
    if still_open {
        // Not locked: nothing was cancelled. The window says why, since the idle lock has no
        // button the user pressed.
        let _ = app.emit("vault-lock-failed", locked.clone().err().unwrap_or_default());
        return locked;
    }
    let locked = locked.map_err(|e| {
        engine.stop();
        format!("The hunt was stopped. {e}")
    });
    let _ = app.emit("vault-locked", locked.clone().err().unwrap_or_default());
    app.state::<SharedBackup>().held().forget();
    locked
}

impl Default for Engine {
    fn default() -> Self {
        let card = Card { state: "starting", ..Card::default() };
        Self { run: Mutex::default(), gpu: Arc::default(), card: Arc::new(Mutex::new(card)), touched: Arc::new(Mutex::new(Instant::now())), busy: Arc::default() }
    }
}

impl Engine {
    pub(crate) fn stop(&self) {
        if let Some(run) = self.run.held().take() {
            run.store(false, Ordering::SeqCst);
        }
    }

    /// Waits, for at most `limit`, until the hunt's threads have finished: one of them may be
    /// putting its last find into the vault.
    pub(crate) fn settle(&self, limit: Duration) {
        let asked = Instant::now();
        while self.busy.load(Ordering::SeqCst) > 0 && asked.elapsed() < limit {
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn touch(&self) {
        *self.touched.held() = Instant::now();
    }

    /// True from the moment a hunt is started until its last thread has finished. A hunt that
    /// has just found its key, or was just told to stop, still counts: one of its threads may be
    /// about to put a find into the vault.
    fn hunting(&self) -> bool {
        self.run.held().as_ref().is_some_and(|run| run.load(Ordering::SeqCst)) || self.busy.load(Ordering::SeqCst) > 0
    }

    /// The idle lock. The clock is here in the core, so a window that hangs can't keep the vault
    /// open: the window only reports activity (`engine_touch`). A running
    /// hunt does not keep the vault open either: it carries on under the locked vault (`lock_all`).
    pub fn watch_idle(&self, app: AppHandle) {
        let touched = self.touched.clone();
        std::thread::spawn(move || {
            let mut was_open = false;
            loop {
                std::thread::sleep(Duration::from_secs(5));
                let engine = app.state::<Engine>();
                let open = {
                    let shared = app.state::<SharedVault>();
                    let mut vault = shared.held();
                    // A hunt that ended under a locked vault: its one-off key is not needed any
                    // more, once everything it found is in the file.
                    if vault.guarding() && !engine.hunting() {
                        let _ = vault.end_hunt();
                    }
                    vault.status() == "open"
                };
                // Opening the vault counts as activity.
                if open && !was_open {
                    engine.touch();
                }
                was_open = open;
                let idle = touched.held().elapsed();
                if lock_due(open, idle) {
                    let _ = lock_all(&app);
                    // A lock that could not write leaves the vault open. It still counts as
                    // "was open", so the next round tries again instead of taking the open vault
                    // for fresh activity and waiting another 15 minutes.
                    was_open = app.state::<SharedVault>().held().status() == "open";
                }
            }
        });
    }

    /// Sets up the graphics card in the background, so the window opens right away.
    pub fn warm_up(&self, app: AppHandle) {
        let (gpu, card) = (self.gpu.clone(), self.card.clone());
        std::thread::spawn(move || {
            // A driver that crashes instead of reporting an error must not take the app with it.
            let opened = std::panic::catch_unwind(Gpu::open).unwrap_or_else(|_| Err("the graphics driver crashed".into()));
            let now = match opened {
                Ok(mut g) => {
                    // The card's fastest build is remembered next to the vault file.
                    if let Ok(dir) = app.path().app_local_data_dir() {
                        g.tune(dir.join("tune.json"));
                    }
                    let now = Card { state: "ready", name: g.name.clone(), note: g.note(), tuning: g.tuning(), driver: g.driver.clone(), vendor: g.vendor, changed: g.changed };
                    g.take_note();
                    *gpu.held() = Some(g);
                    now
                }
                Err(_) => Card { state: "none", ..Card::default() },
            };
            *card.held() = now.clone();
            let _ = app.emit("engine-about", about_now(now));
        });
    }
}

fn threads() -> usize {
    std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2).saturating_sub(1).max(1)
}

/// Writes the base58 address of `seed`'s public key into `out` and returns its length.
fn address_of(seed: &[u8; 32], out: &mut [u8; 44]) -> usize {
    let public = SigningKey::from_bytes(seed).verifying_key().to_bytes();
    bs58::encode(public).onto(&mut out[..]).expect("a 32-byte key always fits in 44 characters")
}

/// Second check, by a different route: decode the address back to bytes and compare it with a
/// public key derived again from the seed.
fn verify(seed: &[u8; 32], address: &str) -> bool {
    let mut decoded = [0u8; 32];
    match bs58::decode(address).onto(&mut decoded[..]) {
        Ok(32) => decoded == SigningKey::from_bytes(seed).verifying_key().to_bytes(),
        _ => false,
    }
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// Everything the threads of one hunt share.
#[derive(Clone)]
struct Hunt {
    pat: Option<Arc<Pattern>>,
    list: Option<Arc<List>>,
    finds: Arc<AtomicU64>,
    run: Arc<AtomicBool>,
    tried: Arc<AtomicU64>,
    on_gpu: Arc<AtomicBool>,
    vault: SharedVault,
    app: AppHandle,
    /// The engine's count of live hunt threads (`Engine::busy`).
    busy: Arc<AtomicUsize>,
    /// This hunt's own live threads. Its reporter waits for these, not for a later hunt's.
    own: Arc<AtomicUsize>,
}

impl Hunt {
    /// Starts one of the hunt's threads. It counts as alive from this call on, not from when the
    /// thread gets going, so there is no moment when a started hunt looks finished.
    ///
    /// A thread that dies of a bug must not leave a hunt that looks alive and does nothing:
    /// the hunt is stopped, and the window is told.
    fn go(&self, work: impl FnOnce(Hunt) + Send + 'static) {
        let (hunt, working) = (self.clone(), Working::new(&self.busy, &self.own));
        let (run, tried, app) = (self.run.clone(), self.tried.clone(), self.app.clone());
        std::thread::spawn(move || {
            let _working = working;
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| work(hunt))).is_err() {
                run.store(false, Ordering::SeqCst);
                let vault_error = "The hunt stopped after an internal error. What it found before is safe.".to_string();
                let _ = app.emit("hunt-tick", Tick { tried: tried.load(Ordering::Relaxed), rate: 0.0, elapsed_ms: 0, gpu: false, vault_error });
            }
        });
    }

    /// Decides what to do with a key that an engine's quick check let through. The address is
    /// derived here, checked by the second route, and compared in full with the main pattern and
    /// the hunt list. False means the key fits nothing, so the quick check was wrong.
    fn candidate(&self, seed: Zeroizing<[u8; 32]>) -> bool {
        let mut buf = [0u8; 44];
        let n = address_of(&seed, &mut buf);
        let address = String::from_utf8_lossy(&buf[..n]).into_owned();
        if !verify(&seed, &address) {
            return false;
        }
        if let Some(pat) = self.pat.as_ref().filter(|p| p.matches(&buf[..n])) {
            // The main pattern: the first key ends the hunt.
            if self.run.swap(false, Ordering::SeqCst) {
                self.keep("hunt-hit", address, seed, pat.start.len(), pat.end.len());
            }
            return true;
        }
        let Some(list) = &self.list else { return false };
        let mut state = list.state.held();
        let Some(taken) = state.0.take(&buf[..n]) else { return false };
        if taken.fresh {
            state.1 = Arc::new(state.0.pack());
            list.version.fetch_add(1, Ordering::SeqCst);
            let finished = self.pat.is_none() && state.0.done();
            drop(state);
            self.finds.fetch_add(1, Ordering::Relaxed);
            self.keep("hunt-find", address, seed, taken.start_len, taken.end_len);
            // Nothing left to look for.
            if finished && self.run.swap(false, Ordering::SeqCst) {
                let _ = self.app.emit("hunt-end", self.finds.load(Ordering::Relaxed));
            }
        }
        true
    }

    /// Puts the key into the vault and tells the UI.
    fn keep(&self, event: &str, address: String, seed: Zeroizing<[u8; 32]>, prefix_len: usize, suffix_len: usize) {
        let view = EntryView { address, prefix_len, suffix_len, tries: self.tried.load(Ordering::Relaxed), at: now_ms() };
        // The main pattern's key is written at once. Hunt list finds can come in bursts, so the
        // vault writes those at most once a second (`Vault::add_soon`).
        let entry = Entry { view: view.clone(), seed };
        let (saved, held) = {
            let mut vault = self.vault.held();
            let saved = if event == "hunt-hit" { vault.add(entry) } else { vault.add_soon(entry) };
            // A find a locked hunt could not write is not lost: it is held, locked, in memory.
            (saved, vault.holding())
        };
        let finds = self.finds.load(Ordering::Relaxed);
        let hit = Hit { entry: view, saved: saved.is_ok() || held, error: saved.err().unwrap_or_default(), finds };
        let _ = self.app.emit(event, hit);
    }

    /// The hunt list's current lookup table, if it changed since `seen`.
    fn newer_table(&self, seen: &mut u64) -> Option<Arc<Packed>> {
        let list = self.list.as_ref()?;
        let version = list.version.load(Ordering::SeqCst);
        if version == *seen {
            return None;
        }
        *seen = version;
        Some(list.state.held().1.clone())
    }

    fn on_cpu(&self) {
        self.on_gpu.store(false, Ordering::Relaxed);
        for _ in 0..threads() {
            self.go(Hunt::cpu_worker);
        }
    }

    /// One fresh draw from the operating system's random source per key.
    fn cpu_worker(self) {
        let (mut seen, mut table) = (u64::MAX, None);
        let mut buf = [0u8; 44];
        while self.run.load(Ordering::Relaxed) && !self.on_gpu.load(Ordering::Relaxed) {
            if let Some(newer) = self.newer_table(&mut seen) {
                table = Some(newer);
            }
            for _ in 0..64 {
                let mut seed = Zeroizing::new([0u8; 32]);
                OsRng.fill_bytes(&mut seed[..]);
                self.tried.fetch_add(1, Ordering::Relaxed);
                let n = address_of(&seed, &mut buf);
                let addr = &buf[..n];
                if self.pat.as_ref().is_some_and(|p| p.matches(addr)) || table.as_ref().is_some_and(|t| t.hit(addr)) {
                    self.candidate(seed);
                    break;
                }
            }
        }
    }

    /// Runs batches on the graphics card. If the card fails, or reports a match the CPU does not
    /// agree with, it is dropped until the app restarts and the hunt carries on with the processor.
    fn on_card(self, gpu: Arc<Mutex<Option<Gpu>>>, card: Arc<Mutex<Card>>) {
        let mut slot = gpu.held();
        // A panic in the middle of a batch counts as a card that failed: its batch key is
        // wiped below like any other failure's, and the hunt carries on with the processor.
        let healthy = match slot.as_mut() {
            Some(g) => std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.card_loop(g, &card))).unwrap_or(false),
            None => false,
        };
        if healthy {
            return;
        }
        // A card that failed in the middle of a batch may still hold that batch's key.
        if let Some(g) = slot.as_mut() {
            g.wipe();
        }
        *slot = None;
        drop(slot);
        let off = Card { state: "none", ..Card::default() };
        *card.held() = off.clone();
        let _ = self.app.emit("engine-about", about_now(off));
        self.on_cpu();
    }

    /// For a hunt that began on the processor while the graphics card was still being set up:
    /// hands the hunt over as soon as the card is ready. The processor threads stop by themselves.
    fn move_to_card_when_ready(self, gpu: Arc<Mutex<Option<Gpu>>>, card: Arc<Mutex<Card>>) {
        while self.run.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(500));
            let state = card.held().state;
            if state == "ready" {
                self.on_gpu.store(true, Ordering::Relaxed);
                return self.on_card(gpu, card);
            }
            if state == "none" {
                return;
            }
        }
    }

    /// False means the card can no longer be trusted.
    fn card_loop(&self, gpu: &mut Gpu, card: &Mutex<Card>) -> bool {
        if gpu.set_pattern(self.pat.as_deref()).is_err() || gpu.set_list(None).is_err() {
            return false;
        }
        let mut seen = u64::MAX;
        while self.run.load(Ordering::Relaxed) {
            if let Some(table) = self.newer_table(&mut seen) {
                if gpu.set_list(Some(&table)).is_err() {
                    return false;
                }
            }
            let Ok((n, seeds)) = gpu.batch() else { return false };
            self.tried.fetch_add(n, Ordering::Relaxed);
            if let Some(note) = gpu.take_note() {
                let now = {
                    let mut c = card.held();
                    c.note = note;
                    c.tuning = gpu.tuning();
                    c.clone()
                };
                let _ = self.app.emit("engine-about", about_now(now));
            }
            // A batch can report a word twice before the card has the updated table; `candidate`
            // keeps the first and passes over the rest. A report that fits nothing is a fault.
            if !seeds.into_iter().all(|seed| self.candidate(seed)) {
                return false;
            }
        }
        true
    }

    /// Reports progress four times a second. The speed is an average over the last two seconds,
    /// which stays steady even though the graphics card counts in big batches.
    fn reporter(self) {
        let t0 = Instant::now();
        let mut window = VecDeque::from([(0u64, t0)]);
        loop {
            std::thread::sleep(Duration::from_millis(250));
            if !self.run.load(Ordering::Relaxed) {
                // The hunt was told to stop, but a thread may still be in the middle of a batch
                // with a find in it. Wait for the last one, so that find still has somewhere to go.
                let asked = Instant::now();
                while self.own.load(Ordering::SeqCst) > 0 && asked.elapsed() < Duration::from_secs(30) {
                    std::thread::sleep(Duration::from_millis(20));
                }
                // The hunt is over: write whatever finds are still waiting. If it ran under a
                // locked vault, its one-off key is forgotten too, unless a new hunt has started.
                let flushed = {
                    let mut vault = self.vault.held();
                    let flushed = vault.flush();
                    if vault.guarding() && !self.app.state::<Engine>().hunting() {
                        let _ = vault.end_hunt();
                    }
                    flushed
                };
                if let Err(vault_error) = flushed {
                    let tick = Tick { tried: self.tried.load(Ordering::Relaxed), rate: 0.0, elapsed_ms: t0.elapsed().as_millis() as u64, gpu: false, vault_error };
                    let _ = self.app.emit("hunt-tick", tick);
                }
                // However the hunt ended (found, list done, stopped from the lock screen or by a
                // lock, a thread that died), the window hears that it is over. Unless a new hunt
                // has started since: the window shows that one, and it is not over. The check
                // and the message happen under the lock a new hunt is installed under.
                let engine = self.app.state::<Engine>();
                let current = engine.run.held();
                if !current.as_ref().is_some_and(|run| !Arc::ptr_eq(run, &self.run)) {
                    let _ = self.app.emit("hunt-over", ());
                }
                break;
            }
            let vault_error = self.vault.held().save_due().err().unwrap_or_default();
            let (now, now_t) = (self.tried.load(Ordering::Relaxed), Instant::now());
            if window.len() == 8 {
                window.pop_front();
            }
            let (then, then_t) = window[0];
            window.push_back((now, now_t));
            let tick = Tick {
                tried: now,
                rate: (now - then) as f64 / (now_t - then_t).as_secs_f64(),
                elapsed_ms: t0.elapsed().as_millis() as u64,
                gpu: self.on_gpu.load(Ordering::Relaxed),
                vault_error,
            };
            let _ = self.app.emit("hunt-tick", tick);
        }
    }
}

#[tauri::command]
pub fn about(engine: State<Engine>) -> About {
    about_now(engine.card.held().clone())
}

#[tauri::command]
pub fn engine_details(app: AppHandle, engine: State<Engine>) -> Details {
    let card = engine.card.held().clone();
    let tuned = tune_file(&app).ok().and_then(|p| gpu::tuned_for(&p, &card.name, &card.driver));
    Details { cpu: cpu_name(), threads: threads(), card, tuned }
}

/// The card is timed again the next time the app starts.
#[tauri::command]
pub fn engine_retune(app: AppHandle, engine: State<Engine>) -> Result<(), String> {
    let card = engine.card.held().clone();
    gpu::redo(&tune_file(&app)?, &card.name, &card.driver);
    Ok(())
}

/// The user's answer to "share this card's speed?". Yes sends the card's name, its driver, the
/// app version, which build won and the measured speeds, and nothing else. It goes through the
/// same ask-first wire as the backup, so the Send window shows the exact message first, and
/// "Don't send" there leaves the question open. No is only written down.
#[tauri::command(async)]
pub fn engine_share(app: AppHandle, engine: State<Engine>, backup: State<SharedBackup>, yes: bool) -> Result<(), String> {
    let card = engine.card.held().clone();
    let path = tune_file(&app)?;
    if yes {
        let t = gpu::tuned_for(&path, &card.name, &card.driver).filter(|t| t.stock_rate > 0.0).ok_or("There is no measured speed for this card yet.")?;
        backup.held().share(json!({
            "card": t.card,
            "driver": t.driver,
            "app": t.app,
            "choice": t.choice,
            "stock_rate": t.stock_rate.round() as u64,
            "alt_rate": t.alt_rate.round() as u64,
            "best_rate": t.best_rate.round() as u64,
        }))?;
    }
    gpu::set_shared(&path, &card.name, &card.driver, if yes { "yes" } else { "no" });
    Ok(())
}

/// Off the window's thread: a long hunt list takes a moment to add up.
#[tauri::command(async)]
pub fn hunt_estimate(start: String, end: String, any_case: bool, list: String, soon_tries: f64) -> Result<Estimate, String> {
    let (pat, words) = plan(&start, &end, any_case, &list)?;
    Ok(estimate(&pat, &words, soon_tries))
}

#[tauri::command]
pub fn hunt_start(
    app: AppHandle,
    engine: State<Engine>,
    vault: State<SharedVault>,
    start: String,
    end: String,
    any_case: bool,
    list: String,
) -> Result<Estimate, String> {
    let (pat, words) = plan(&start, &end, any_case, &list)?;
    let numbers = estimate(&pat, &words, 0.0);
    let run = Arc::new(AtomicBool::new(true));
    {
        let vault = vault.held();
        if vault.status() != "open" {
            return Err("Unlock the vault first, so there is somewhere safe to put the key.".into());
        }
        // Counted as running before the vault is let go: a lock that comes right after this
        // sees the hunt and keeps a place for its finds.
        if let Some(old) = engine.run.held().replace(run.clone()) {
            old.store(false, Ordering::SeqCst);
        }
    }
    let state = engine.card.held().state;
    let on_gpu = state == "ready";
    let hunt = Hunt {
        pat: pat.map(Arc::new),
        list: words.map(|w| {
            let table = Arc::new(w.pack());
            Arc::new(List { state: Mutex::new((w, table)), version: AtomicU64::new(0) })
        }),
        finds: Arc::default(),
        run,
        tried: Arc::default(),
        on_gpu: Arc::new(AtomicBool::new(on_gpu)),
        vault: vault.inner().clone(),
        app,
        busy: engine.busy.clone(),
        own: Arc::default(),
    };
    let (gpu, card) = (engine.gpu.clone(), engine.card.clone());
    if on_gpu {
        hunt.go(move |hunt| hunt.on_card(gpu, card));
    } else {
        hunt.on_cpu();
        if state == "starting" {
            hunt.go(move |hunt| hunt.move_to_card_when_ready(gpu, card));
        }
    }
    std::thread::spawn(move || hunt.reporter());
    Ok(numbers)
}

#[tauri::command]
pub fn hunt_stop(engine: State<Engine>) {
    engine.stop();
}

#[tauri::command]
pub fn vault_status(vault: State<SharedVault>) -> &'static str {
    vault.held().status()
}

/// `beside`: the username the password goes with, for a VanityCloud password.
#[tauri::command]
pub fn password_check(password: String, beside: Option<String>) -> Strength {
    let password = Zeroizing::new(password);
    match beside.as_deref() {
        Some(known) if !known.is_empty() => vault::strength_beside(&password, &[known]),
        _ => vault::strength(&password),
    }
}

// Every command that takes a password or a recovery key wraps it in `Zeroizing` first, so the
// core's copy is wiped from memory when the command is done. (The copy in the window, where it
// was typed, is the web view's and can't be wiped from here.)
//
// The three commands below run the slow password step, so they stay off the UI thread.

#[tauri::command(async)]
pub fn vault_create(vault: State<SharedVault>, ask: State<crate::backup::SharedAsk>, password: String) -> Result<String, String> {
    let password = Zeroizing::new(password);
    let mut vault = vault.held();
    let made = vault.create(&password, vault::DEFAULT_KDF)?;
    // Under the vault lock, like the `close` of a lock, so the two can't cross.
    ask.reopen();
    Ok(made)
}

/// Opens the vault. `Older` and `Changed` are warnings for the user, answered with
/// `vault_accept` or `vault_lock`.
#[tauri::command(async)]
pub fn vault_unlock(vault: State<SharedVault>, ask: State<crate::backup::SharedAsk>, password: String) -> Result<Opened, String> {
    let password = Zeroizing::new(password);
    let mut vault = vault.held();
    let opened = vault.unlock(&password)?;
    ask.reopen();
    Ok(opened)
}

#[tauri::command(async)]
pub fn vault_recover(vault: State<SharedVault>, ask: State<crate::backup::SharedAsk>, recovery_key: String, password: String) -> Result<Opened, String> {
    let (recovery_key, password) = (Zeroizing::new(recovery_key), Zeroizing::new(password));
    let mut vault = vault.held();
    let opened = vault.recover(&recovery_key, &password, vault::DEFAULT_KDF)?;
    ask.reopen();
    Ok(opened)
}

/// "Open anyway", after an `Older` or `Changed` warning.
#[tauri::command(async)]
pub fn vault_accept(vault: State<SharedVault>) -> Result<(), String> {
    vault.held().accept()
}

/// Locking the vault also drops the backup session, which holds opened keys of its own. A hunt
/// that is running carries on under the locked vault.
#[tauri::command(async)]
pub fn vault_lock(app: AppHandle) -> Result<(), String> {
    lock_all(&app)
}

/// The window saw a click, a key press or a scroll: the idle clock starts again.
#[tauri::command]
pub fn engine_touch(engine: State<Engine>) {
    engine.touch();
}

/// Checks the vault password without changing anything (the first step of "delete everything").
#[tauri::command(async)]
pub fn vault_check(vault: State<SharedVault>, password: String) -> Result<(), String> {
    let password = Zeroizing::new(password);
    vault.held().check(&password)
}

/// "Delete everything", the last step: stops any hunt, forgets the backup session and deletes
/// the vault file. The VanityCloud account is deleted before this, by the UI, through the backup.
#[tauri::command(async)]
pub fn vault_destroy(
    engine: State<Engine>,
    vault: State<SharedVault>,
    backup: State<crate::backup::SharedBackup>,
    ask: State<crate::backup::SharedAsk>,
    password: String,
) -> Result<(), String> {
    let password = Zeroizing::new(password);
    vault.held().check(&password)?;
    engine.stop();
    // Nothing more is asked or sent, and a Send window that is open is answered "don't send".
    ask.close();
    backup.held().forget();
    vault.held().destroy(&password)
}

#[tauri::command]
pub fn vault_list(vault: State<SharedVault>) -> Vec<EntryView> {
    vault.held().list()
}

// A secret key leaves the vault in three ways: shown, copied or saved as a file. Each asks for the
// vault password again, so an open vault left unattended does not give its keys away. The check is
// the slow password step, so these stay off the UI thread.

#[tauri::command(async)]
pub fn vault_secret(vault: State<SharedVault>, address: String, password: String) -> Result<String, String> {
    let password = Zeroizing::new(password);
    let vault = vault.held();
    vault.check(&password)?;
    vault.secret_base58(&address)
}

/// Copies a secret key to the clipboard (kept out of clipboard history, cleared after 30 seconds)
/// without it passing through the window.
#[tauri::command(async)]
pub fn vault_copy_secret(vault: State<SharedVault>, address: String, password: String) -> Result<(), String> {
    let password = Zeroizing::new(password);
    let secret = {
        let vault = vault.held();
        vault.check(&password)?;
        Zeroizing::new(vault.secret_base58(&address)?)
    };
    crate::clip::copy(&secret)
}

/// Saves the Solana keypair file into the user's Downloads folder and returns where it went.
#[tauri::command(async)]
pub fn vault_export(app: AppHandle, vault: State<SharedVault>, address: String, password: String) -> Result<String, String> {
    let password = Zeroizing::new(password);
    let dir = app.path().download_dir().map_err(|_| "Could not find your Downloads folder.")?;
    let vault = vault.held();
    vault.check(&password)?;
    Ok(vault.export_json(&address, &dir)?.display().to_string())
}

/// Deletes these keys from the vault on this PC, writing the vault file once. Like showing a key,
/// it takes the vault password: an open vault alone is not enough to destroy a key.
///
/// `backed_up`: the keys the window told the user have a copy in VanityCloud. The window knows
/// that from a listing that may be old (a key removed on another PC since), so the backup is
/// asked again here, and nothing is deleted unless every one of those copies is still there.
#[tauri::command(async)]
pub fn vault_delete(vault: State<SharedVault>, backup: State<SharedBackup>, addresses: Vec<String>, password: String, backed_up: Vec<String>) -> Result<usize, String> {
    let password = Zeroizing::new(password);
    vault.held().check(&password)?;
    if !backed_up.is_empty() {
        let missing = backup.held().missing(&backed_up).map_err(|e| format!("Nothing was deleted: VanityCloud could not be asked whether it still has the copy. {e}"))?;
        if missing > 0 {
            let what = if missing == 1 { "a copy of 1 of these keys".to_string() } else { format!("copies of {missing} of these keys") };
            return Err(format!("Nothing was deleted: VanityCloud no longer has {what}."));
        }
    }
    vault.held().delete_many(&addresses)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_zero_seed_gives_the_known_public_key() {
        // Widely published ed25519 value for the all-zero seed.
        let public = SigningKey::from_bytes(&[0u8; 32]).verifying_key().to_bytes();
        let hex: String = public.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29");
    }

    #[test]
    fn address_round_trips_and_verify_catches_a_wrong_seed() {
        let seed = [7u8; 32];
        let mut out = [0u8; 44];
        let n = address_of(&seed, &mut out);
        let address = std::str::from_utf8(&out[..n]).unwrap();
        assert!((43..=44).contains(&n));
        assert!(verify(&seed, address));
        assert!(!verify(&[8u8; 32], address));
        assert!(!verify(&seed, "not-base58-0OIl"));
    }

    #[test]
    fn a_plan_needs_a_pattern_or_a_list() {
        assert!(plan("", "", false, "").is_err());
        assert!(plan("", "", false, "ab").is_err());
        let (pat, words) = plan("", "", false, "moon ted").unwrap();
        assert!(pat.is_none());
        let e = estimate(&pat, &words, 0.0);
        assert!(e.mean == 0.0 && e.words == 2 && e.list_mean > 0.0);
        let (pat, words) = plan("te", "", true, " ").unwrap();
        let e = estimate(&pat, &words, 0.0);
        assert!(e.mean > 0.0 && e.words == 0 && e.list_mean == 0.0);
    }
}

#[cfg(test)]
mod idle_tests {
    use super::*;

    #[test]
    fn the_vault_locks_only_when_open_and_idle_long_enough() {
        assert!(!lock_due(true, IDLE - Duration::from_secs(1)));
        assert!(lock_due(true, IDLE));
        assert!(!lock_due(false, IDLE * 4));
    }
}
