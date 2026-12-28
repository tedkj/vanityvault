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

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use rand_core::{OsRng, RngCore};
use serde::Serialize;
use serde_json::json;
use tauri::{AppHandle, Emitter, Manager, State};
use zeroize::Zeroizing;

use crate::backup::{SharedBackup, WireError};
use crate::gpu::{self, Gpu, Halt, Trouble, Tuned};
use crate::list::{Packed, Taken, Words};
use crate::pattern::Pattern;
use crate::speed::Speed;
use crate::vault::{self, Entry, EntryView, Opened, Strength, Vault};
use crate::Held;

pub type SharedVault = Arc<Mutex<Vault>>;

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct Hit {
    /// Which hunt found it: the number the window gave that hunt.
    hunt: u64,
    #[serde(flatten)]
    entry: EntryView,
    /// False when the key could not be written to the vault file; `error` says why.
    saved: bool,
    /// The key is not in the file yet but is held in memory, and is written at the next chance.
    waiting: bool,
    error: String,
    /// Hunt list finds so far in this hunt.
    finds: u64,
    /// Average tries between hunt list finds from here on: found words are not looked for again.
    list_mean: f64,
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
fn plan(start: &str, end: &str, any_case: bool, words: Words) -> Result<(Option<Pattern>, Option<Words>), String> {
    let words = (words.len() > 0).then_some(words);
    if start.is_empty() && end.is_empty() && words.is_some() {
        return Ok((None, words));
    }
    Ok((Some(Pattern::parse(start, end, any_case)?), words))
}

fn estimate(pat: &Option<Pattern>, words: &Option<Words>, soon: f64) -> Estimate {
    Estimate {
        mean: pat.as_ref().map_or(0.0, Pattern::mean_tries),
        words: words.as_ref().map_or(0, Words::len),
        list_mean: words.as_ref().map_or(0.0, Words::mean_tries),
        soon,
    }
}

/// The hunt list while a hunt runs. `version` goes up whenever a word is ticked off, which tells
/// the engines to pick up the changed lookup table.
struct List {
    state: Mutex<Live>,
    version: AtomicU64,
}

struct Live {
    words: Words,
    table: Arc<Packed>,
    /// Count addresses, even when one ticks off several words.
    finds: u64,
    /// Every place in the table that has changed since the hunt began, in order. `version` is
    /// how many there are, so an engine that has seen some knows which ones are new to it.
    changed: Vec<usize>,
}

impl List {
    fn new(words: Words) -> Self {
        let table = Arc::new(words.pack());
        let live = Live { words, table, finds: 0, changed: Vec::new() };
        Self { state: Mutex::new(live), version: AtomicU64::new(0) }
    }

    /// The count and the remaining odds advance together, even with several CPU workers.
    fn take(&self, address: &[u8]) -> Option<Taken> {
        let mut state = self.state.held();
        let live = &mut *state;
        let taken = live.words.take(address)?;
        if taken.fresh {
            let places = live.words.strike(&taken, Arc::make_mut(&mut live.table));
            live.changed.extend(places);
            live.finds += 1;
            self.version.store(live.changed.len() as u64, Ordering::SeqCst);
        }
        Some(taken)
    }

    fn progress(&self) -> (u64, f64) {
        let live = self.state.held();
        (live.finds, live.words.mean_tries())
    }

    /// Every find must have reached the vault and been reported before the summary.
    fn final_count(&self, workers: usize) -> Option<u64> {
        if workers != 0 {
            return None;
        }
        let live = self.state.held();
        live.words.done().then_some(live.finds)
    }
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct Tick {
    hunt: u64,
    tried: u64,
    rate: f64,
    /// Average with and without window focus. Zero until enough work has been measured.
    focus_rates: [f64; 2],
    elapsed_ms: u64,
    /// True while the graphics card is doing the work.
    gpu: bool,
    /// Empty unless writing waiting finds to the vault file just failed.
    vault_error: String,
}

/// The graphics card as the UI sees it: "starting" while it is being set up and checked,
/// "restarting" while it is set up again after a driver error, "ready" when hunts will use it,
/// "none" when this PC hunts on the processor.
#[derive(Clone, Default, Serialize)]
pub struct Card {
    state: &'static str,
    name: String,
    /// A few words about the card's tuning, or empty (see gpu.rs).
    note: String,
    /// True while the engine is finding the card's fastest build.
    tuning: bool,
    /// Actual on-card timing, after driver setup. Focus matters during this phase.
    measuring: bool,
    /// The timing has waited long enough for the window's focus and carries on without it.
    background: bool,
    driver: String,
    /// "nvidia", "amd", "intel" or empty.
    vendor: &'static str,
    /// "driver" or "card" when that is new since the last timing on this PC, else empty.
    changed: &'static str,
    /// The build the card hunts with right now, "stock" or "reg128". Not always the one that is
    /// remembered as the fastest: that one can fail to build or fail its check at the next start.
    build: &'static str,
    /// Why a card that worked is out of use until the app restarts: "wrong" after an answer that
    /// was not true, "driver" when its driver kept failing. Empty for "none" when none was found.
    fault: &'static str,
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
    // Even generations are focused. A brief switch away and back invalidates a sample.
    focus: AtomicU64,
    benchmark: Mutex<Benchmark>,
    // The GPU lock is held for the whole hunt. Changing profiles must not wait for it.
    profile: Mutex<gpu::Profile>,
    gpu: Arc<Mutex<Option<Gpu>>>,
    card: Arc<Mutex<Card>>,
    /// The last click, key press or scroll the window reported.
    touched: Arc<Mutex<Instant>>,
    /// When the card's driver failed lately (`give_up`).
    failures: Arc<Mutex<Vec<Instant>>>,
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

/// A card whose driver fails is set up again after each of these waits, in seconds, until one try
/// works: a reset or a driver update can take minutes.
const REOPEN_AFTER: [u64; 6] = [5, 20, 60, 180, 600, 1800];
/// A driver that fails this many times within an hour is not worth going back to.
const MAX_FAILURES: usize = 5;

/// Notes one more driver failure. True when it is one too many.
fn give_up(failures: &mut Vec<Instant>, now: Instant) -> bool {
    failures.retain(|t| now.duration_since(*t) < Duration::from_secs(3600));
    failures.push(now);
    failures.len() >= MAX_FAILURES
}

/// A replacement hunt may already hold the card when an older worker wakes up. That worker
/// must retire promptly so the old reporter can flush its last finds.
fn claim_card<'a, T>(gpu: &'a Mutex<T>, run: &AtomicBool) -> Option<MutexGuard<'a, T>> {
    while run.load(Ordering::SeqCst) {
        match gpu.try_lock() {
            Ok(slot) => return Some(slot),
            Err(TryLockError::Poisoned(e)) => return Some(e.into_inner()),
            Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(20)),
        }
    }
    None
}

/// The card for work outside a hunt, or None while something else has it. A driver that panicked
/// under this lock leaves it poisoned, which says nothing about the card in there now.
fn idle_card<T>(gpu: &Mutex<T>) -> Option<MutexGuard<'_, T>> {
    match gpu.try_lock() {
        Ok(slot) => Some(slot),
        Err(TryLockError::Poisoned(e)) => Some(e.into_inner()),
        Err(TryLockError::WouldBlock) => None,
    }
}

/// Runs `work` on the card in the slot. A panic counts as a driver that failed, as in a hunt.
fn attempt<T, R>(slot: &mut Option<T>, work: impl FnOnce(&mut T) -> Result<R, Halt>) -> Result<R, Halt> {
    let gpu = slot.as_mut().ok_or_else(|| Halt::CalledOff("The graphics card is unavailable.".into()))?;
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| work(gpu)))
        .unwrap_or_else(|_| Err(Halt::Failed(Trouble::Hiccup("the graphics driver crashed".into()))))
}

/// Takes a card that went wrong out of its slot, and says what the window shows from here on:
/// "none" for one that reported something untrue or whose driver keeps failing, which is not used
/// again until the app restarts, and "restarting" for one that is worth setting up again.
fn take_out<T>(slot: &mut Option<T>, wipe: impl FnOnce(&mut T), failures: &mut Vec<Instant>, trouble: &Trouble) -> Card {
    if let Some(mut gpu) = slot.take() {
        // A card that failed in the middle of a batch may still hold that batch's key. A driver
        // this far gone may crash here too, and that must not stop the rest.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            wipe(&mut gpu);
            drop(gpu);
        }));
    }
    let fault = match trouble {
        Trouble::Lied(_) => "wrong",
        Trouble::Hiccup(_) if give_up(failures, Instant::now()) => "driver",
        Trouble::Hiccup(_) => "",
    };
    Card { state: if fault.is_empty() { "restarting" } else { "none" }, fault, ..Card::default() }
}

/// Opens the card, checks it and gives it the build it runs fastest. A driver that crashes
/// instead of reporting an error must not take the app with it.
fn open_card(app: &AppHandle) -> Result<(Gpu, Card), String> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut g = Gpu::open()?;
        // The card's fastest build is remembered next to the vault file.
        if let Ok(path) = tune_file(app) {
            g.tune(path);
        }
        let now = Card { state: "ready", name: g.name.clone(), note: g.note(), tuning: g.tuning(), measuring: g.measuring(), background: g.background(), driver: g.driver.clone(), vendor: g.vendor, changed: g.changed, build: g.active_build(), fault: "" };
        g.take_note();
        Ok((g, now))
    }))
    .unwrap_or_else(|_| Err("the graphics driver crashed".into()))
}

/// Keeps the PC from going to sleep while a hunt runs. The screen may still turn off. Windows
/// ties this to the thread that asks, so it ends with that thread whatever happens.
fn stay_awake(on: bool) {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Power::{SetThreadExecutionState, ES_CONTINUOUS, ES_SYSTEM_REQUIRED};
        unsafe { SetThreadExecutionState(if on { ES_CONTINUOUS | ES_SYSTEM_REQUIRED } else { ES_CONTINUOUS }) };
    }
    #[cfg(not(windows))]
    let _ = on;
}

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
    let (locked, still_open, _closing) = {
        let shared = app.state::<SharedVault>();
        let mut vault = shared.held();
        let locked = if engine.hunting() { vault.lock_for_hunt() } else { vault.lock() };
        let still_open = vault.status() == "open";
        if !still_open {
            engine.benchmark.held().cancel();
        }
        // Cancel pending prompts under the vault mutex. Even a quick unlock
        // cannot resume the old backup while forget() waits for the network.
        let closing = (!still_open).then(|| ask.close());
        (locked, still_open, closing)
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
        Self {
            run: Mutex::default(),
            focus: AtomicU64::new(0),
            benchmark: Mutex::default(),
            profile: Mutex::default(),
            gpu: Arc::default(),
            card: Arc::new(Mutex::new(card)),
            touched: Arc::new(Mutex::new(Instant::now())),
            failures: Arc::default(),
            busy: Arc::default(),
        }
    }
}

impl Engine {
    pub(crate) fn set_focus(&self, focused: bool) {
        let _ = self.focus.try_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
            ((v % 2 == 0) != focused).then(|| v.wrapping_add(1))
        });
    }

    /// Goes up every time the window gains or loses focus. Even ones are in focus.
    fn focus_generation(&self) -> u64 {
        self.focus.load(Ordering::SeqCst)
    }

    fn focus_token(&self) -> Option<u64> {
        Some(self.focus_generation()).filter(|v| v % 2 == 0)
    }

    pub(crate) fn cancel_benchmark(&self) {
        self.benchmark.held().cancel();
    }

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

    /// The one thing that happens to a card that went wrong, in a hunt or in a benchmark: it is
    /// taken out, the window is told, and it is set up again in the background if it is worth it.
    /// Returns whether it is gone for good.
    fn retire(&self, app: &AppHandle, mut slot: MutexGuard<Option<Gpu>>, trouble: &Trouble) -> bool {
        let now = take_out(&mut slot, Gpu::wipe, &mut self.failures.held(), trouble);
        *self.card.held() = now.clone();
        drop(slot);
        let gone = now.state == "none";
        let _ = app.emit("engine-about", about_now(now));
        if !gone {
            reopen(app.clone(), self.gpu.clone(), self.card.clone());
        }
        gone
    }

    /// Sets up the graphics card in the background, so the window opens right away.
    pub fn warm_up(&self, app: AppHandle) {
        let (gpu, card) = (self.gpu.clone(), self.card.clone());
        std::thread::spawn(move || {
            let now = match open_card(&app) {
                Ok((g, now)) => {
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
    /// The window's number for this hunt, sent back with everything the hunt reports.
    id: u64,
    pat: Option<Arc<Pattern>>,
    list: Option<Arc<List>>,
    run: Arc<AtomicBool>,
    /// The main pattern's key has been found. Apart from `run`: a key that turns up in the last
    /// batch after Stop is still the key the user was after, and is kept.
    won: Arc<AtomicBool>,
    tried: Arc<AtomicU64>,
    speed: Arc<Mutex<Speed>>,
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
        let (id, run, tried, app) = (self.id, self.run.clone(), self.tried.clone(), self.app.clone());
        std::thread::spawn(move || {
            let _working = working;
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| work(hunt))).is_err() {
                run.store(false, Ordering::SeqCst);
                let vault_error = "The hunt stopped after an internal error. What it found before is safe.".to_string();
                let _ = app.emit("hunt-tick", Tick { hunt: id, tried: tried.load(Ordering::Relaxed), rate: 0.0, focus_rates: [0.0; 2], elapsed_ms: 0, gpu: false, vault_error });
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
            if !self.won.swap(true, Ordering::SeqCst) {
                self.run.store(false, Ordering::SeqCst);
                self.keep("hunt-hit", address, seed, pat.start.len(), pat.end.len());
            }
            return true;
        }
        let Some(list) = &self.list else { return false };
        let Some(taken) = list.take(&buf[..n]) else { return false };
        if taken.fresh {
            self.keep("hunt-find", address, seed, taken.start_len, taken.end_len);
            if self.pat.is_none() && list.state.held().words.done() {
                self.run.store(false, Ordering::SeqCst);
            }
        }
        true
    }

    /// Puts the key into the vault and tells the UI.
    fn keep(&self, event: &str, address: String, seed: Zeroizing<[u8; 32]>, prefix_len: usize, suffix_len: usize) {
        let view = EntryView { address, prefix_len, suffix_len, tries: self.tried.load(Ordering::Relaxed), at: now_ms() };
        // The main pattern's key is written at once. Hunt list finds can come in bursts, so the
        // vault writes those at most once a second (`Vault::add_soon`).
        let entry = Entry { view: view.clone(), seed: vault::Secret::of(&seed) };
        let (saved, unwritten) = {
            let mut vault = self.vault.held();
            let saved = if event == "hunt-hit" { vault.add(entry) } else { vault.add_soon(entry) };
            // A find that could not be written is not lost: it is held in memory.
            (saved, vault.unwritten())
        };
        let (finds, list_mean) = self.list.as_ref().map_or((0, 0.0), |list| list.progress());
        let hit = Hit {
            hunt: self.id,
            entry: view,
            saved: saved.is_ok(),
            waiting: saved.is_err() && unwritten,
            error: saved.err().unwrap_or_default(),
            finds,
            list_mean,
        };
        let _ = self.app.emit(event, hit);
    }

    /// The hunt list's lookup table, if it changed since `seen` (u64::MAX: never seen), and the
    /// places that changed since. None for those means all of it is new.
    fn newer_table(&self, seen: &mut u64) -> Option<(Arc<Packed>, Option<Vec<usize>>)> {
        let list = self.list.as_ref()?;
        if list.version.load(Ordering::SeqCst) == *seen {
            return None;
        }
        let live = list.state.held();
        let changed = live.changed.get(*seen as usize..).map(<[usize]>::to_vec);
        *seen = live.changed.len() as u64;
        Some((live.table.clone(), changed))
    }

    /// Each group gets its own stop flag. A driver error just after a handoff can switch the
    /// hunt back to CPU before the old workers have checked their flags.
    fn on_cpu(&self) -> Arc<AtomicBool> {
        let focus = self.app.state::<Engine>().focus_generation();
        *self.speed.held() = Speed::new(false, Instant::now(), self.tried.load(Ordering::Relaxed), focus);
        let active = Arc::new(AtomicBool::new(true));
        for _ in 0..threads() {
            if !self.run.load(Ordering::Relaxed) {
                break;
            }
            let active = active.clone();
            self.go(move |hunt| hunt.cpu_worker(&active));
        }
        active
    }

    /// One fresh draw from the operating system's random source per key.
    fn cpu_worker(self, active: &AtomicBool) {
        let (mut seen, mut table) = (u64::MAX, None);
        let mut buf = [0u8; 44];
        while self.run.load(Ordering::Relaxed) && active.load(Ordering::Relaxed) {
            if let Some((newer, _)) = self.newer_table(&mut seen) {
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

    /// Runs batches on the graphics card. If that fails, the hunt carries on with the processor.
    /// A card that reported something untrue is dropped until the app restarts. One whose driver
    /// failed is set up again, checks and all, and the hunt moves back to it.
    fn on_card(self, gpu: Arc<Mutex<Option<Gpu>>>, card: Arc<Mutex<Card>>) {
        let Some(mut slot) = claim_card(&gpu, &self.run) else { return };
        // A panic in the middle of a batch counts as a driver that failed: its batch key is
        // wiped in `take_out` like any other failure's.
        let end = match slot.as_mut() {
            Some(g) => std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.card_loop(g, &card)))
                .unwrap_or_else(|_| Err(Trouble::Hiccup("the graphics driver crashed".into()))),
            // Another hunt met the failure first: the card is being set up again, or is gone.
            None => {
                drop(slot);
                let active = self.on_cpu();
                return self.move_to_card_when_ready(gpu, card, active);
            }
        };
        let Err(trouble) = end else { return };
        let gone = self.app.state::<Engine>().retire(&self.app, slot, &trouble);
        let active = self.on_cpu();
        if !gone {
            self.move_to_card_when_ready(gpu, card, active);
        }
    }

    /// For a hunt that began on the processor while the graphics card was still being set up:
    /// hands the hunt over as soon as the card is ready. The processor threads stop by themselves.
    fn move_to_card_when_ready(self, gpu: Arc<Mutex<Option<Gpu>>>, card: Arc<Mutex<Card>>, active: Arc<AtomicBool>) {
        while self.run.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(500));
            let state = card.held().state;
            if state == "ready" {
                active.store(false, Ordering::Relaxed);
                return self.on_card(gpu, card);
            }
            if state == "none" {
                return;
            }
        }
    }

    /// Hunts on the card until the hunt is over, or until something goes wrong with the card.
    fn card_loop(&self, gpu: &mut Gpu, card: &Mutex<Card>) -> Result<(), Trouble> {
        let engine = self.app.state::<Engine>();
        gpu.set_pattern(self.pat.as_deref())?;
        gpu.set_list(None)?;
        let mut last_profile = None;
        let mut seen = u64::MAX;
        while self.run.load(Ordering::Relaxed) {
            if let Some((table, changed)) = self.newer_table(&mut seen) {
                match changed {
                    Some(places) => gpu.patch_list(&table, &places)?,
                    None => gpu.set_list(Some(&table))?,
                }
            }
            let profile = *engine.profile.held();
            if last_profile != Some(profile) {
                gpu.set_profile(profile);
                last_profile = Some(profile);
                *self.speed.held() = Speed::new(true, Instant::now(), self.tried.load(Ordering::Relaxed), engine.focus_generation());
            }
            let (n, seeds) = gpu.hunt_batch(|| engine.focus_token())?;
            let tried = self.tried.fetch_add(n, Ordering::Relaxed) + n;
            self.speed.held().record(Instant::now(), tried, engine.focus_generation());
            if let Some(note) = gpu.take_note() {
                let now = {
                    let mut c = card.held();
                    c.note = note;
                    c.tuning = gpu.tuning();
                    c.measuring = gpu.measuring();
                    c.background = gpu.background();
                    c.build = gpu.active_build();
                    c.clone()
                };
                let _ = self.app.emit("engine-about", about_now(now));
            }
            // A batch can report a word twice before the card has the updated table; `candidate`
            // keeps the first and passes over the rest. A report that fits nothing is a fault.
            if !seeds.into_iter().all(|seed| self.candidate(seed)) {
                return Err(Trouble::Lied("the graphics card reported a match that is not one".into()));
            }
        }
        Ok(())
    }

    /// Progress stays live at four ticks a second. Speed has its own time window.
    fn reporter(self) {
        stay_awake(true);
        let t0 = Instant::now();
        let engine = self.app.state::<Engine>();
        loop {
            std::thread::sleep(Duration::from_millis(250));
            if !self.run.load(Ordering::Relaxed) {
                stay_awake(false);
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
                    let tick = Tick { hunt: self.id, tried: self.tried.load(Ordering::Relaxed), rate: 0.0, focus_rates: [0.0; 2], elapsed_ms: t0.elapsed().as_millis() as u64, gpu: false, vault_error };
                    let _ = self.app.emit("hunt-tick", tick);
                }
                // A worker can finish the last word before another has reported an earlier one.
                // Only the reporter sees the whole list after all the workers have finished.
                let complete = self.list.as_ref().filter(|_| self.pat.is_none())
                    .and_then(|list| list.final_count(self.own.load(Ordering::SeqCst)));
                // However the hunt ended (found, list done, stopped from the lock screen or by a
                // lock, a thread that died), the window hears that it is over. Unless a new hunt
                // has started since: the window shows that one, and it is not over. The check
                // and the message happen under the lock a new hunt is installed under.
                let current = engine.run.held();
                if !current.as_ref().is_some_and(|run| !Arc::ptr_eq(run, &self.run)) {
                    if let Some(finds) = complete {
                        let _ = self.app.emit("hunt-end", json!({ "hunt": self.id, "finds": finds }));
                    }
                    let _ = self.app.emit("hunt-over", self.id);
                }
                break;
            }
            let vault_error = self.vault.held().save_due().err().unwrap_or_default();
            let tried = self.tried.load(Ordering::Relaxed);
            let (rate, gpu, focus_rates) = self.speed.held().read(Instant::now(), tried, engine.focus_generation());
            let tick = Tick {
                hunt: self.id,
                tried,
                rate,
                focus_rates,
                elapsed_ms: t0.elapsed().as_millis() as u64,
                gpu,
                vault_error,
            };
            let _ = self.app.emit("hunt-tick", tick);
        }
    }
}

/// Sets the card up again after its driver failed, in the background. Whatever hunts by then is
/// waiting for its state to say "ready" (`move_to_card_when_ready`).
fn reopen(app: AppHandle, gpu: Arc<Mutex<Option<Gpu>>>, card: Arc<Mutex<Card>>) {
    std::thread::spawn(move || {
        let opened = REOPEN_AFTER.iter().find_map(|&secs| {
            std::thread::sleep(Duration::from_secs(secs));
            open_card(&app).ok()
        });
        let now = match opened {
            Some((g, now)) => {
                *gpu.held() = Some(g);
                now
            }
            None => Card { state: "none", fault: "driver", ..Card::default() },
        };
        *card.held() = now.clone();
        let _ = app.emit("engine-about", about_now(now));
    });
}

#[tauri::command]
pub fn about(engine: State<Engine>) -> About {
    about_now(engine.card.held().clone())
}

#[tauri::command]
pub fn engine_set_profile(engine: State<Engine>, profile: gpu::Profile) {
    *engine.profile.held() = profile;
}

#[tauri::command]
pub fn engine_details(app: AppHandle, engine: State<Engine>) -> Details {
    let card = engine.card.held().clone();
    let tuned = tune_file(&app).ok().and_then(|p| gpu::tuned_for(&p, &card.name, &card.driver));
    Details { cpu: cpu_name(), threads: threads(), card, tuned }
}

/// Only a completed, foreground benchmark in this Engine dialog can be shared.
/// The last result in tune.json is for display only.
#[derive(Clone, Serialize)]
struct Score {
    card: String,
    driver: String,
    app: &'static str,
    choice: &'static str,
    benchmark_version: u32,
    benchmark_rate: u64,
    /// A random number for this one run, so the server stores it once however often it is sent.
    run: String,
}

#[derive(Default)]
struct Benchmark {
    running: bool,
    cancelled: bool,
    result: Option<Score>,
    /// This score was sent and no clear answer came back: it may be stored.
    unsure: bool,
}

/// What became of a score the user chose to share.
#[derive(Debug, PartialEq, Serialize)]
#[serde(tag = "outcome", rename_all = "lowercase")]
pub enum Shared {
    Sent,
    /// Certainly not stored: it never left this PC, or the server said no.
    Unsent { message: String },
    /// It was sent and the answer got lost.
    Unconfirmed { message: String },
}

const FOCUS_LOST: &str = "VanityVault lost focus. This result was discarded. Keep this window in front and try again.";

impl Benchmark {
    fn begin(&mut self, hunting: bool, focus: Option<u64>) -> Result<u64, String> {
        if self.running {
            return Err("A benchmark is already running.".into());
        }
        if hunting {
            return Err("Stop the hunt before benchmarking.".into());
        }
        let token = focus.ok_or(FOCUS_LOST)?;
        self.result = None;
        self.unsure = false;
        self.cancelled = false;
        self.running = true;
        Ok(token)
    }

    fn cancel(&mut self) {
        self.cancelled = true;
        self.result = None;
    }

    /// Takes the answer to a try at sharing. Once a try has gone unanswered, only a clear yes ends
    /// the doubt: a no to a later try says nothing about the first.
    fn shared(&mut self, answer: Result<(), WireError>) -> Shared {
        match answer {
            Ok(()) => {
                self.result = None;
                self.unsure = false;
                Shared::Sent
            }
            Err(e) if self.unsure || e.unclear() => {
                self.unsure = true;
                Shared::Unconfirmed { message: e.message }
            }
            Err(e) => Shared::Unsent { message: e.message },
        }
    }

    fn check(&self, start: u64, current: Option<u64>) -> Result<(), String> {
        if self.cancelled {
            return Err("Benchmark cancelled. Nothing was sent.".into());
        }
        if current != Some(start) {
            return Err(FOCUS_LOST.into());
        }
        Ok(())
    }
}

#[derive(Serialize)]
#[serde(tag = "phase", rename_all = "lowercase")]
pub enum BenchmarkEvent {
    Warmup { remaining: u64 },
    Measuring { remaining: u64 },
    Done { rate: u64 },
    Failed { message: String },
}

/// What the user reads when the card, and not the user, ended a benchmark.
fn benchmark_fault(trouble: &Trouble, gone: bool) -> &'static str {
    match trouble {
        Trouble::Lied(_) => "The graphics card gave a wrong answer, so this run has no result. Hunts use the processor until you restart VanityVault.",
        Trouble::Hiccup(_) if gone => "The graphics driver has failed too often in the last hour. Hunts use the processor until you restart VanityVault.",
        Trouble::Hiccup(_) => "The graphics driver stopped answering, so this run has no result. The card is being set up again: try once more when the sidebar shows it.",
    }
}

#[tauri::command]
pub fn engine_cancel_benchmark(engine: State<Engine>) {
    engine.cancel_benchmark();
}

#[tauri::command]
pub fn engine_benchmark(
    app: AppHandle,
    engine: State<Engine>,
    vault: State<SharedVault>,
    progress: tauri::ipc::Channel<BenchmarkEvent>,
) -> Result<(), String> {
    let path = tune_file(&app)?;
    let start = {
        let open = vault.held();
        if open.status() != "open" {
            return Err("Unlock the vault before benchmarking.".into());
        }
        let card = engine.card.held().clone();
        match card.state {
            "ready" if card.tuning => return Err("Wait for the graphics card to finish tuning during a hunt.".into()),
            "ready" => {}
            "none" => return Err("No graphics card is in use, so there is nothing to benchmark.".into()),
            _ => return Err("The graphics card is being set up. Try again in a moment.".into()),
        }
        engine.benchmark.held().begin(engine.hunting(), engine.focus_token())?
    };
    let worker = std::thread::Builder::new().name("GPU benchmark".into()).spawn(move || {
        let engine = app.state::<Engine>();
        let check = || engine.benchmark.held().check(start, engine.focus_token());
        let result: Result<Score, String> = match idle_card(&engine.gpu) {
            None => Err("The graphics card is busy. Try again in a moment.".into()),
            Some(mut slot) => {
                let result = attempt(&mut slot, |gpu| {
                    let rate = gpu.benchmark(check, |measuring, remaining| {
                        let event = if measuring { BenchmarkEvent::Measuring { remaining } } else { BenchmarkEvent::Warmup { remaining } };
                        if progress.send(event).is_err() {
                            engine.cancel_benchmark();
                        }
                    })?;
                    Ok(Score {
                        card: gpu.name.clone(),
                        driver: gpu.driver.clone(),
                        app: env!("CARGO_PKG_VERSION"),
                        choice: gpu.active_build(),
                        benchmark_version: gpu::BENCHMARK_VERSION,
                        benchmark_rate: rate,
                        run: vault::hex(&vault::random::<16>()),
                    })
                });
                result.map_err(|halt| match halt {
                    Halt::CalledOff(message) => message,
                    // The same as when it happens in a hunt.
                    Halt::Failed(trouble) => benchmark_fault(&trouble, engine.retire(&app, slot, &trouble)).into(),
                })
            }
        };
        let event = {
            let mut bench = engine.benchmark.held();
            bench.running = false;
            match result.and_then(|score| bench.check(start, engine.focus_token()).map(|()| score)) {
                Ok(score) => {
                    let rate = score.benchmark_rate;
                    gpu::save_benchmark(&path, &score.card, &score.driver, rate);
                    bench.result = Some(score);
                    BenchmarkEvent::Done { rate }
                }
                Err(message) => BenchmarkEvent::Failed { message },
            }
        };
        let _ = progress.send(event);
    });
    if worker.is_err() {
        engine.benchmark.held().running = false;
        return Err("Could not start the benchmark.".into());
    }
    Ok(())
}

/// The card is timed again the next time the app starts.
#[tauri::command]
pub fn engine_retune(app: AppHandle, engine: State<Engine>) -> Result<(), String> {
    let card = engine.card.held().clone();
    let mut bench = engine.benchmark.held();
    if bench.running {
        return Err("Wait for the benchmark to finish.".into());
    }
    bench.result = None;
    gpu::redo(&tune_file(&app)?, &card.name, &card.driver);
    Ok(())
}

/// Only the core supplies the measured rate. The existing speed request
/// always opens the Send dialog, even after granting automatic backup consent.
#[tauri::command(async)]
pub fn engine_share(app: AppHandle, engine: State<Engine>, backup: State<SharedBackup>) -> Result<Shared, String> {
    let card = engine.card.held().clone();
    let path = tune_file(&app)?;
    let score = engine.benchmark.held().result.clone()
        .filter(|s| s.card == card.name && s.driver == card.driver && card.state == "ready" && !card.tuning)
        .ok_or("Run a fresh benchmark before sharing this card's speed.")?;
    let answer = backup.held().share(json!(score));
    let shared = engine.benchmark.held().shared(answer);
    match shared {
        Shared::Sent => gpu::set_shared(&path, &card.name, &card.driver, "yes"),
        Shared::Unconfirmed { .. } => gpu::set_shared(&path, &card.name, &card.driver, "unsure"),
        Shared::Unsent { .. } => {}
    }
    Ok(shared)
}

/// The user doesn't want to share this card's speed. Nothing is sent.
#[tauri::command]
pub fn engine_keep_private(app: AppHandle, engine: State<Engine>) -> Result<(), String> {
    let card = engine.card.held().clone();
    engine.benchmark.held().result = None;
    gpu::set_shared(&tune_file(&app)?, &card.name, &card.driver, "no");
    Ok(())
}

/// Off the window's thread: a long hunt list takes a moment to add up.
#[tauri::command(async)]
pub fn hunt_estimate(start: String, end: String, any_case: bool, list: String, soon_tries: f64) -> Result<Estimate, String> {
    let (words, soon) = Words::parse_with_forecast(&list, any_case, soon_tries)?;
    let (pat, words) = plan(&start, &end, any_case, words)?;
    Ok(estimate(&pat, &words, soon))
}

/// `hunt`: the window's own number for this hunt. Everything the hunt reports carries it, so the
/// window can tell a late word from an earlier hunt from news about this one.
#[tauri::command(async)]
#[allow(clippy::too_many_arguments)]
pub fn hunt_start(
    app: AppHandle,
    engine: State<Engine>,
    vault: State<SharedVault>,
    hunt: u64,
    start: String,
    end: String,
    any_case: bool,
    list: String,
) -> Result<Estimate, String> {
    let (pat, words) = plan(&start, &end, any_case, Words::parse(&list, any_case)?)?;
    let numbers = estimate(&pat, &words, 0.0);
    let run = Arc::new(AtomicBool::new(true));
    {
        let vault = vault.held();
        if vault.status() != "open" {
            return Err("Unlock the vault first, so there is somewhere safe to put the key.".into());
        }
        // Hunt and benchmark reservations both happen under the vault lock.
        let mut benchmark = engine.benchmark.held();
        if benchmark.running {
            return Err("Stop the GPU benchmark before starting a hunt.".into());
        }
        benchmark.result = None;
        // Counted as running before the vault is let go: a lock that comes right after this
        // sees the hunt and keeps a place for its finds.
        if let Some(old) = engine.run.held().replace(run.clone()) {
            old.store(false, Ordering::SeqCst);
        }
    }
    let state = engine.card.held().state;
    let on_gpu = state == "ready";
    let hunt = Hunt {
        id: hunt,
        won: Arc::default(),
        pat: pat.map(Arc::new),
        list: words.map(|w| Arc::new(List::new(w))),
        run,
        tried: Arc::default(),
        speed: Arc::new(Mutex::new(Speed::new(on_gpu, Instant::now(), 0, engine.focus_generation()))),
        vault: vault.inner().clone(),
        app,
        busy: engine.busy.clone(),
        own: Arc::default(),
    };
    let (gpu, card) = (engine.gpu.clone(), engine.card.clone());
    if on_gpu {
        hunt.go(move |hunt| hunt.on_card(gpu, card));
    } else {
        let active = hunt.on_cpu();
        if state == "starting" || state == "restarting" {
            hunt.go(move |hunt| hunt.move_to_card_when_ready(gpu, card, active));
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
    let made = crate::making_key(|| vault.create(&password, vault::DEFAULT_KDF))?;
    // Under the vault lock, like the `close` of a lock, so the two can't cross.
    ask.reopen();
    Ok(made)
}

/// Opens the vault. `Older`, `Changed` and `Damaged` are warnings for the user, answered with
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

/// A new vault recovery key in place of the old one. Takes the vault password.
#[tauri::command(async)]
pub fn vault_renew_recovery(vault: State<SharedVault>, password: String) -> Result<String, String> {
    let password = Zeroizing::new(password);
    crate::making_key(|| vault.held().renew_recovery(&password))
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
    engine.cancel_benchmark();
    // Nothing more is asked or sent, and a Send window that is open is answered "don't send".
    let _closing = ask.close();
    backup.held().forget();
    finish_destroy(&mut vault.held(), &ask, &password)
}

/// Reopen requests only if deletion failed and the vault is still open. The caller keeps the
/// vault mutex throughout so a simultaneous lock cannot leave the gate open by mistake.
fn finish_destroy(vault: &mut Vault, ask: &crate::backup::Ask, password: &str) -> Result<(), String> {
    let result = vault.destroy(password);
    if result.is_err() && vault.status() == "open" {
        ask.reopen();
    }
    result
}

/// For someone who can open the vault no more: moves its file aside, so a new vault can be made.
/// Nothing is deleted. Returns where the file is now.
#[tauri::command(async)]
pub fn vault_set_aside(engine: State<Engine>, vault: State<SharedVault>) -> Result<String, String> {
    if engine.hunting() {
        return Err("Stop the hunt first: its finds belong to this vault.".into());
    }
    let mut vault = vault.held();
    if vault.guarding() {
        vault.end_hunt()?;
    }
    Ok(vault.set_aside()?.display().to_string())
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
    fn a_benchmark_requires_idle_foreground_and_detects_a_brief_focus_loss() {
        let engine = Engine::default();
        let mut b = engine.benchmark.held();
        assert!(b.begin(true, engine.focus_token()).is_err());
        engine.set_focus(false);
        assert!(b.begin(false, engine.focus_token()).is_err());
        engine.set_focus(true);
        let start = b.begin(false, engine.focus_token()).unwrap();
        assert!(b.begin(false, engine.focus_token()).is_err());
        engine.set_focus(true);
        assert!(b.check(start, engine.focus_token()).is_ok());
        engine.set_focus(false);
        engine.set_focus(true);
        assert_eq!(b.check(start, engine.focus_token()).unwrap_err(), FOCUS_LOST);
        b.cancel();
        assert!(b.check(start, engine.focus_token()).unwrap_err().contains("cancelled"));
    }

    #[test]
    fn sharing_contains_only_the_standalone_measurement() {
        let score = Score {
            card: "test".into(), driver: "test".into(), app: "0.4.3", choice: "reg128",
            benchmark_version: gpu::BENCHMARK_VERSION, benchmark_rate: 158_000_000, run: "00ff".into(),
        };
        assert_eq!(json!(score), json!({"card":"test","driver":"test","app":"0.4.3","choice":"reg128",
            "benchmark_version":1,"benchmark_rate":158_000_000,"run":"00ff"}));
        let mut b = Benchmark { result: Some(score), ..Default::default() };
        b.cancel();
        assert!(b.result.is_none());
    }

    #[test]
    fn an_unanswered_share_stays_in_doubt_until_a_clear_yes() {
        let err = |status, unsent| WireError { status, message: "why".into(), unsent };
        let score = Score {
            card: "test".into(), driver: "test".into(), app: "0.4.3", choice: "stock",
            benchmark_version: 1, benchmark_rate: 1, run: "00ff".into(),
        };
        let mut b = Benchmark { result: Some(score), ..Default::default() };
        // Not sent, or refused: certainly not stored, and the score can be sent again.
        for (status, unsent) in [(0, true), (400, false), (429, false)] {
            assert_eq!(b.shared(Err(err(status, unsent))), Shared::Unsent { message: "why".into() });
            assert!(b.result.is_some() && !b.unsure);
        }
        // Sent and unanswered. From here a cancel, a refusal or no connection leaves the doubt.
        for (status, unsent) in [(0, false), (0, true), (429, false), (500, false)] {
            assert_eq!(b.shared(Err(err(status, unsent))), Shared::Unconfirmed { message: "why".into() });
            assert_eq!(b.result.as_ref().unwrap().run, "00ff");
        }
        assert_eq!(b.shared(Ok(())), Shared::Sent);
        assert!(b.result.is_none() && !b.unsure);
        // A new run starts without the old one's doubt.
        b.unsure = true;
        b.begin(false, Some(0)).unwrap();
        assert!(!b.unsure);
        assert_eq!(json!(Shared::Unconfirmed { message: "why".into() }), json!({"outcome":"unconfirmed","message":"why"}));
        assert_eq!(json!(Shared::Sent), json!({"outcome":"sent"}));
    }

    /// Every way a benchmark can end, each followed by another benchmark and by a hunt.
    #[test]
    fn a_benchmark_treats_the_card_as_a_hunt_does() {
        type Work = fn(&mut &'static str) -> Result<u64, Halt>;
        let cases: [(&str, Work, &str, &str); 5] = [
            ("cancelled", |_| Err(Halt::CalledOff("Benchmark cancelled.".into())), "ready", ""),
            ("focus lost", |_| Err(Halt::CalledOff(FOCUS_LOST.into())), "ready", ""),
            ("driver error", |_| Err(Trouble::Hiccup("reset".into()).into()), "restarting", ""),
            ("driver panic", |_| panic!("the driver crashed (this panic is part of the test)"), "restarting", ""),
            ("wrong answer", |_| Err(Trouble::Lied("not a match".into()).into()), "none", "wrong"),
        ];
        for (name, work, after, why) in cases {
            let gpu = Mutex::new(Some("card"));
            let mut failures = Vec::new();
            let mut wiped = 0;
            let mut slot = idle_card(&gpu).expect(name);
            // One at a time: a second benchmark has to wait its turn.
            assert!(idle_card(&gpu).is_none());
            let (state, fault) = match attempt(&mut slot, work) {
                Err(Halt::Failed(trouble)) => {
                    let now = take_out(&mut slot, |_| wiped += 1, &mut failures, &trouble);
                    (now.state, now.fault)
                }
                _ => ("ready", ""),
            };
            drop(slot);
            assert_eq!((state, fault), (after, why), "{name}");
            assert_eq!(wiped, usize::from(after != "ready"), "{name}");
            assert_eq!(failures.len(), usize::from(after == "restarting"), "{name}");
            // The next hunt finds the card where it left it, or none, and then runs on the processor.
            let run = AtomicBool::new(true);
            assert_eq!(claim_card(&gpu, &run).unwrap().is_some(), after == "ready", "{name}");
            // The next benchmark runs on the same card, or on the one that was set up again.
            let mut slot = idle_card(&gpu).expect(name);
            if after != "ready" {
                assert!(matches!(attempt(&mut slot, |_| Ok(1)), Err(Halt::CalledOff(_))), "{name}");
                *slot = Some("card, set up again");
            }
            assert!(matches!(attempt(&mut slot, |_| Ok(7)), Ok(7)), "{name}");
        }
        // A driver that keeps failing is given up on, whether hunts or benchmarks met it, and a
        // crash while it is being cleaned up changes nothing.
        let mut failures = vec![Instant::now(); MAX_FAILURES - 1];
        let mut slot = Some("card");
        let trouble = Trouble::Hiccup("reset".into());
        let now = take_out(&mut slot, |_| panic!("so is this one"), &mut failures, &trouble);
        assert_eq!((now.state, now.fault), ("none", "driver"));
        assert!(slot.is_none());
        // A lock a crashed thread left behind is not a busy card.
        let gpu = Mutex::new(Some("card"));
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _slot = gpu.lock().unwrap();
            panic!("and this one");
        }));
        assert!(gpu.is_poisoned());
        assert!(idle_card(&gpu).unwrap().is_some());
    }

    #[test]
    fn list_summary_waits_for_the_last_worker_and_counts_addresses() {
        let list = List::new(Words::parse("abc abcde xyz", false).unwrap());
        assert!(list.final_count(0).is_none());
        assert!(list.take(b"abcde123xyz").unwrap().fresh);
        assert!(!list.take(b"abcde456xyz").unwrap().fresh);
        let (finds, mean) = list.progress();
        assert_eq!(finds, 1);
        assert!(mean > 0.0);
        assert!(list.take(b"xyz123abcde").unwrap().fresh);
        assert!(list.take(b"xyz123abc").unwrap().fresh);
        assert_eq!(list.progress(), (3, 0.0));
        assert_eq!(list.final_count(1), None);
        assert_eq!(list.final_count(0), Some(3));
    }

    #[test]
    fn stopped_hunt_does_not_wait_for_another_hunts_card() {
        let slot = Arc::new(Mutex::new(()));
        let busy = slot.held();
        let run = Arc::new(AtomicBool::new(true));
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = {
            let (slot, run) = (slot.clone(), run.clone());
            std::thread::spawn(move || tx.send(claim_card(&slot, &run).is_none()).unwrap())
        };
        // Stopped while it waits, and not before it has begun to.
        assert!(rx.recv_timeout(Duration::from_millis(150)).is_err());
        run.store(false, Ordering::SeqCst);
        assert!(rx.recv_timeout(Duration::from_secs(3)).unwrap());
        drop(busy);
        worker.join().unwrap();
        assert!(claim_card(&slot, &run).is_none());
        assert!(claim_card(&slot, &AtomicBool::new(true)).is_some());
    }

    #[test]
    fn failed_destroy_reopens_requests_only_while_the_vault_is_open() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/test-vaults");
        let path = dir.join(format!("engine-destroy-{}-{}.json", std::process::id(), now_ms()));
        let mut vault = Vault::new(path.clone());
        let ask = crate::backup::Ask::default();
        let password = "plum-Trombone-41-glacier-kite";
        vault.create(password, vault::Kdf { m_kib: 64, t: 1, p: 1 }).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        std::fs::write(&path, b"changed").unwrap();
        assert!(finish_destroy(&mut vault, &ask, password).is_err());
        assert!(ask.is_open());
        std::fs::write(&path, bytes).unwrap();
        vault.lock().unwrap();
        drop(ask.close());
        assert!(finish_destroy(&mut vault, &ask, "wrong").is_err());
        assert!(!ask.is_open());
        finish_destroy(&mut vault, &ask, password).unwrap();
        assert!(!ask.is_open());
    }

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
    fn a_driver_gets_a_few_failures_an_hour() {
        let (t0, mut failures) = (Instant::now(), Vec::new());
        for minute in 0..4 {
            assert!(!give_up(&mut failures, t0 + Duration::from_secs(60 * minute)));
        }
        // Hours later the old ones no longer count, and one a day never adds up.
        for day in 1..10 {
            assert!(!give_up(&mut failures, t0 + Duration::from_secs(86_400 * day)));
        }
        let t1 = t0 + Duration::from_secs(86_400 * 20);
        let verdicts: Vec<bool> = (0..5).map(|s| give_up(&mut failures, t1 + Duration::from_secs(s))).collect();
        assert_eq!(verdicts, [false, false, false, false, true]);
    }

    #[test]
    fn a_plan_needs_a_pattern_or_a_list() {
        let plan = |s, e, any, list| super::plan(s, e, any, Words::parse(list, any)?);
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

    #[test]
    fn preview_counts_unique_words_and_keeps_the_main_estimate_separate() {
        let preview = hunt_estimate("ted".into(), "".into(), true, "abc ABC xyz".into(), 1e12).unwrap();
        assert_eq!(preview.words, 2);
        assert_eq!(preview.soon, 4.0);
        assert_eq!(preview.mean, Pattern::parse("ted", "", true).unwrap().mean_tries());
        assert_eq!(preview.list_mean, Words::parse("abc xyz", true).unwrap().mean_tries());
        let empty = hunt_estimate("ted".into(), "".into(), true, "".into(), 1e12).unwrap();
        assert_eq!(empty.soon, 0.0);
        assert_eq!(empty.mean, preview.mean);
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
