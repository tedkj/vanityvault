//! The local vault: one encrypted file that holds every key the app finds.
//!
//! Scheme (the online backup in `backup.rs` uses the same building blocks):
//! - password -> Argon2id -> master key -> HKDF-SHA256 -> `kek`;
//! - a random 32-byte vault key, stored twice: wrapped with `kek`, and wrapped with a key derived
//!   from the printed recovery key;
//! - each entry is XChaCha20-Poly1305 under the vault key with a random 24-byte nonce.
//!
//! The AAD ties every blob to this vault and to its role, so blobs can't be swapped around.
//! Nothing in the file is readable without the password or the recovery key, addresses included.
//!
//! Every entry is tamper-proof on its own; the `state` record makes the file tamper-evident as a
//! whole. It holds a save counter and a fingerprint of the list of keys, locked with the vault
//! key, so a key that was cut out shows. The last counter is also remembered outside the file
//! (`remembering`), so an older copy of the whole file shows too. Both are warnings, not refusals:
//! putting a backup back is a fair thing to do, and whoever can swap the file can also wipe that
//! memory. See `Opened`.
//!
//! A hunt can carry on while the vault is locked (`lock_for_hunt`). The vault key and every
//! decrypted secret are forgotten as in any lock. What stays in memory is a one-off key made for
//! that stretch of the hunt: it locks the stretch's new finds, which wait in the file's `waiting`
//! list, and it opens nothing else. The one-off key is itself in the file, locked with the vault
//! key, so the next unlock can open the finds, check each against its address and move them into
//! the vault proper. Nobody without the one-off key or the vault key can add a find to that list,
//! and the state record names the stretches the file should hold, so one that was cut out, or an
//! old one put back, shows. A hunt under a locked vault only ever writes over the file it wrote
//! last: if another file has taken its place, it holds its finds in memory until the next unlock.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use ed25519_dalek::SigningKey;
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const FORMAT: u32 = 1;
/// The format number of a file that holds waiting finds. Versions before 0.4.0 know nothing of
/// them and would drop them at their next save, so they must refuse such a file, and they do
/// refuse any format but 1. Once the finds have joined the vault the file is format 1 again.
const FORMAT_WAITING: u32 = 2;
/// Hunt list finds that come within this long of the last save wait for the next one, so a
/// burst of hundreds of finds is one write of the file and not hundreds (see `add_soon`).
const SAVE_GAP: Duration = Duration::from_secs(1);
const MIN_SCORE: u8 = 4;
pub(crate) const RECOVERY_BYTES: usize = 20;
const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// 32 secret bytes that are wiped when dropped. They live in a box, so moving a `Secret` moves a
/// pointer: a plain array would be copied, and the copy left behind is never wiped.
#[derive(Clone)]
pub struct Secret(Box<Zeroizing<[u8; 32]>>);

impl Secret {
    fn blank() -> Self {
        Self(Box::new(Zeroizing::new([0u8; 32])))
    }

    pub(crate) fn random() -> Self {
        let mut s = Self::blank();
        OsRng.fill_bytes(&mut s[..]);
        s
    }

    pub(crate) fn of(bytes: &[u8; 32]) -> Self {
        let mut s = Self::blank();
        s.copy_from_slice(bytes);
        s
    }
}

impl std::ops::Deref for Secret {
    type Target = [u8; 32];
    fn deref(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::ops::DerefMut for Secret {
    fn deref_mut(&mut self) -> &mut [u8; 32] {
        &mut self.0
    }
}

/// Argon2id cost. The default takes about a second on a normal PC.
#[derive(Clone, Copy)]
pub struct Kdf {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}
pub const DEFAULT_KDF: Kdf = Kdf { m_kib: 262_144, t: 3, p: 1 };
pub(crate) const MAX_KDF_MEMORY_KIB: u32 = 1_048_576;

#[derive(Serialize, Deserialize, Clone)]
pub(crate) struct Sealed {
    pub(crate) nonce: String,
    pub(crate) ct: String,
}

#[derive(Serialize, Deserialize)]
struct KdfFile {
    alg: String,
    m_kib: u32,
    t: u32,
    p: u32,
    salt: String,
}

#[derive(Serialize, Deserialize)]
struct FileEntry {
    id: String,
    #[serde(flatten)]
    sealed: Sealed,
}

/// The finds of one stretch of a hunt that ran while the vault was locked.
#[derive(Serialize, Deserialize)]
struct Waiting {
    id: String,
    /// The stretch's own key, locked with the vault key.
    key: Sealed,
    /// How many finds there are, locked with the stretch's key, so a find cut off the end shows
    /// (unless the count is put back with it: an earlier save of the same stretch looks whole).
    count: Sealed,
    /// Each find, locked with the stretch's key. Its place in the list is part of what is locked.
    finds: Vec<Sealed>,
}

#[derive(Serialize, Deserialize)]
struct VaultFile {
    format: u32,
    vault_id: String,
    kdf: KdfFile,
    key_by_password: Sealed,
    key_by_recovery: Sealed,
    entries: Vec<FileEntry>,
    /// The username of this vault's VanityCloud account, locked like everything else, so the app
    /// can steer a forgetful user back to it instead of into a second account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cloud: Option<Sealed>,
    /// The addresses of keys the user took out of VanityCloud while keeping them here, locked
    /// like everything else. Automatic backup leaves these alone (`local_only`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    local_only: Option<Sealed>,
    /// The save counter and the fingerprint of the key list (`State`), locked with the vault key.
    /// Files from before version 0.3.2 have none and get one the first time they are opened.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    state: Option<Sealed>,
    /// Finds made while the vault was locked, until the next unlock moves them into `entries`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    waiting: Vec<Waiting>,
    /// Entries that could not be read any more, set apart when the user accepted that (`accept`).
    /// Nothing uses them. They are kept because a damaged key is still the user's to decide on.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    damaged: Vec<FileEntry>,
}

#[derive(Serialize, Deserialize)]
struct State {
    /// Goes up by one with every save of the file.
    n: u64,
    /// SHA-256 over the sorted ids of every entry in the file.
    ids: String,
    /// The ids of the `waiting` records the file holds, sorted. Files from before 0.4.0 have none.
    #[serde(default)]
    waiting: Vec<String>,
    /// A fingerprint of the ways into the vault (`wraps`): the password settings, the vault key
    /// as wrapped by the password and by the recovery key, and the remembered VanityCloud name.
    /// So an old password's wrap that is put back shows. Empty in files from before 0.4.0.
    #[serde(default)]
    wraps: String,
}

/// What opening the vault found. The vault is open in every case; all but the first are for the
/// user to look at and then `accept` or lock again.
#[derive(Serialize, Clone, Copy, PartialEq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Opened {
    Open,
    /// The file is a complete, valid vault, but an older save than this PC last saw.
    Older,
    /// The list of keys is not the one the app last saved, or the state record is gone or unreadable.
    Changed,
    /// Some keys in the file can't be read (a disk error, a broken copy). The rest are open.
    Damaged,
}

/// SHA-256 over the parts of the file that decide who can open it.
fn wraps(file: &VaultFile) -> String {
    let k = &file.kdf;
    let mut h = Sha256::new();
    h.update(format!("{}/{}/{}/{}/{}", k.alg, k.m_kib, k.t, k.p, k.salt).as_bytes());
    for sealed in [Some(&file.key_by_password), Some(&file.key_by_recovery), file.cloud.as_ref()] {
        h.update([0u8]);
        if let Some(s) = sealed {
            h.update(s.nonce.as_bytes());
            h.update([1u8]);
            h.update(s.ct.as_bytes());
        }
    }
    hex(&h.finalize())
}

fn waiting_ids(file: &VaultFile) -> Vec<String> {
    let mut ids: Vec<String> = file.waiting.iter().map(|w| w.id.clone()).collect();
    ids.sort_unstable();
    ids
}

fn fingerprint(file: &VaultFile) -> String {
    let mut ids: Vec<&str> = file.entries.iter().map(|e| e.id.as_str()).collect();
    ids.sort_unstable();
    let mut h = Sha256::new();
    for id in ids {
        h.update(id.as_bytes());
        h.update(b"\n");
    }
    hex(&h.finalize())
}

/// The save counter this PC last saw for a vault, kept in a small file away from the vault file.
fn seen(at: &Option<PathBuf>, vault_id: &str) -> Option<u64> {
    let map: BTreeMap<String, u64> = serde_json::from_slice(&fs::read(at.as_ref()?).ok()?).ok()?;
    map.get(vault_id).copied()
}

/// Remembers a vault's save counter, or forgets the vault with None. Best effort: a PC that
/// can't write this file loses the older-copy warning, nothing else.
fn remember(at: &Option<PathBuf>, vault_id: &str, n: Option<u64>) {
    let Some(at) = at else { return };
    let mut map: BTreeMap<String, u64> = fs::read(at).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    match n {
        Some(n) => map.insert(vault_id.to_string(), n),
        None => map.remove(vault_id),
    };
    if let Some(dir) = at.parent() {
        let _ = fs::create_dir_all(dir);
    }
    // Replaced whole: half a file here would read as "never seen", and the older-copy warning
    // would be gone without a word.
    let tmp = at.with_extension("tmp");
    if fs::write(&tmp, serde_json::to_vec(&map).expect("a map of numbers always serializes")).is_ok() && fs::rename(&tmp, at).is_err() {
        let _ = fs::remove_file(&tmp);
    }
}

/// What the UI may see of a key: everything except the secret.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct EntryView {
    pub address: String,
    pub prefix_len: usize,
    pub suffix_len: usize,
    pub tries: u64,
    pub at: u64,
}

pub struct Entry {
    pub view: EntryView,
    pub seed: Secret,
}

struct Stored {
    id: String,
    entry: Entry,
}

struct Open {
    file: VaultFile,
    key: Secret,
    entries: Vec<Stored>,
    /// How many keys are in the open vault but not in the file yet, and when the file was last
    /// written by `save`.
    unsaved: usize,
    saved_at: Option<Instant>,
    /// The highest save counter known for this vault, from the file or from this PC's memory.
    counter: u64,
    /// SHA-256 of the file as this vault last read or wrote it, to notice another file put in its
    /// place. None for a new vault, which has no file yet.
    written: Option<[u8; 32]>,
    /// True while an `Older`, `Changed` or `Damaged` warning waits for the user's answer. Until `accept`,
    /// the file is written without a new state record, so the warning is still there next time.
    pending: bool,
    /// True once this open vault made a new recovery key. A save from another PC that still has the
    /// old one is then not `later`: it would bring the old key back to life.
    renewed: bool,
}

/// What a hunt holds while the vault is locked under it: the file as last written, and the
/// one-off key of this stretch. No vault key, and no secret from before the lock.
struct Guard {
    file: VaultFile,
    id: String,
    key: Secret,
    unsaved: usize,
    saved_at: Option<Instant>,
    /// SHA-256 of the file as this hunt last wrote it. The hunt writes over that file and no other.
    written: [u8; 32],
}

pub struct Vault {
    path: PathBuf,
    /// Where this PC remembers each vault's last save counter, if anywhere.
    seen: Option<PathBuf>,
    open: Option<Open>,
    /// Set while a hunt carries on under a locked vault. Never together with `open`.
    guard: Option<Guard>,
}

#[derive(Serialize)]
pub struct Strength {
    score: u8,
    pub(crate) ok: bool,
    hint: String,
}

pub fn strength(password: &str) -> Strength {
    strength_beside(password, &[])
}

/// Like `strength`, for a password that goes with other things an attacker knows, such as the
/// username: a password built from those is rated as the easy guess it is.
pub fn strength_beside(password: &str, known: &[&str]) -> Strength {
    if password.is_empty() {
        return Strength { score: 0, ok: false, hint: String::new() };
    }
    let e = zxcvbn::zxcvbn(password, known);
    let score = u8::from(e.score());
    let hint = e.feedback().and_then(|f| f.warning()).map(|w| w.to_string()).unwrap_or_default();
    Strength { score, ok: score >= MIN_SCORE, hint }
}

pub(crate) fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    OsRng.fill_bytes(&mut b);
    b
}

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn master_key(password: &str, kdf: &KdfFile) -> Result<Secret, String> {
    let salt = B64.decode(&kdf.salt).map_err(|_| "The vault file is damaged.")?;
    stretch(password, &salt, Kdf { m_kib: kdf.m_kib, t: kdf.t, p: kdf.p })
}

const NO_MEMORY: &str = "This PC could not run the password step: not enough free memory. Close some other programs and try again.";

/// The slow password step (Argon2id): turns a password and a salt into a master key.
pub(crate) fn stretch(password: &str, salt: &[u8], kdf: Kdf) -> Result<Secret, String> {
    // Enforce the file and backup limit at the allocation site too. Some systems allow
    // reservations much larger than physical memory and fail only as each page is touched.
    if kdf.m_kib > MAX_KDF_MEMORY_KIB {
        return Err("The password settings are not valid.".into());
    }
    let params = Params::new(kdf.m_kib, kdf.t, kdf.p, Some(32)).map_err(|_| "The password settings are not valid.")?;
    let mut out = Secret::blank();
    // The memory the step works in is ours, so that it is wiped when the step is done: the
    // library's own buffer is not.
    // Asked for in a way that can fail: a PC short of memory gets a message and not a dead app.
    let mut work = Zeroizing::new(Vec::new());
    work.try_reserve_exact(params.block_count()).map_err(|_| NO_MEMORY)?;
    work.resize(params.block_count(), argon2::Block::default());
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(password.as_bytes(), salt, &mut out[..], &mut work[..])
        .map_err(|_| NO_MEMORY)?;
    Ok(out)
}

pub(crate) fn derive(ikm: &[u8], info: &str) -> Secret {
    let mut out = Secret::blank();
    Hkdf::<Sha256>::new(None, ikm).expand(info.as_bytes(), &mut out[..]).expect("32 bytes is a valid HKDF length");
    out
}

pub(crate) fn seal(key: &[u8; 32], aad: &str, plain: &[u8]) -> Sealed {
    let nonce = random::<24>();
    let ct = XChaCha20Poly1305::new(Key::from_slice(key))
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: plain, aad: aad.as_bytes() })
        .expect("encrypting in memory cannot fail");
    Sealed { nonce: B64.encode(nonce), ct: B64.encode(ct) }
}

pub(crate) fn unseal(key: &[u8; 32], aad: &str, s: &Sealed) -> Option<Zeroizing<Vec<u8>>> {
    let nonce = B64.decode(&s.nonce).ok().filter(|n| n.len() == 24)?;
    let ct = B64.decode(&s.ct).ok()?;
    XChaCha20Poly1305::new(Key::from_slice(key))
        .decrypt(XNonce::from_slice(&nonce), Payload { msg: &ct, aad: aad.as_bytes() })
        .ok()
        .map(Zeroizing::new)
}

pub(crate) fn to_secret(bytes: &[u8]) -> Option<Secret> {
    bytes.try_into().ok().map(Secret::of)
}

pub(crate) fn recovery_text(bytes: &[u8; RECOVERY_BYTES]) -> String {
    // 20 bytes = 160 bits = 32 base32 characters, shown as 8 groups of 4.
    let (mut out, mut acc, mut bits) = (String::with_capacity(32 + 7), 0u32, 0u32);
    for &b in bytes {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            if !out.is_empty() && (out.len() + 1) % 5 == 0 {
                out.push('-');
            }
            out.push(B32[((acc >> bits) & 31) as usize] as char);
        }
    }
    out
}

pub(crate) fn recovery_bytes(text: &str) -> Option<Zeroizing<[u8; RECOVERY_BYTES]>> {
    let mut out = Zeroizing::new([0u8; RECOVERY_BYTES]);
    let (mut acc, mut bits, mut n) = (0u32, 0u32, 0usize);
    for c in text.chars().filter(|c| !c.is_whitespace() && *c != '-') {
        let v = B32.iter().position(|&a| a as char == c.to_ascii_uppercase())? as u32;
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            *out.get_mut(n)? = (acc >> bits) as u8;
            n += 1;
        }
    }
    // A 33rd digit leaves five spare bits without producing another byte.
    (n == RECOVERY_BYTES && bits == 0).then_some(out)
}

fn aad(vault_id: &str, role: &str) -> String {
    format!("vanityvault/v{FORMAT}/{vault_id}/{role}")
}

impl Entry {
    /// The 64-byte Solana keypair: the secret seed followed by the public key.
    fn keypair(&self) -> Zeroizing<[u8; 64]> {
        let mut kp = Zeroizing::new([0u8; 64]);
        kp[..32].copy_from_slice(&self.seed[..]);
        kp[32..].copy_from_slice(&SigningKey::from_bytes(&self.seed).verifying_key().to_bytes());
        kp
    }

    /// Plaintext of an entry: the 32-byte seed, then the public details as JSON.
    pub(crate) fn plain(&self) -> Zeroizing<Vec<u8>> {
        let view = serde_json::to_vec(&self.view).expect("plain data always serializes");
        // At full size from the start: a buffer that grows leaves its old bytes behind.
        let mut out = Zeroizing::new(Vec::with_capacity(32 + view.len()));
        out.extend_from_slice(&self.seed[..]);
        out.extend_from_slice(&view);
        out
    }

    pub(crate) fn from_plain(plain: &[u8]) -> Option<Self> {
        if plain.len() < 32 {
            return None;
        }
        Some(Self { seed: to_secret(&plain[..32])?, view: serde_json::from_slice(&plain[32..]).ok()? })
    }

    /// True when the secret really is the key of the address it is filed under.
    pub(crate) fn is_consistent(&self) -> bool {
        bs58::encode(SigningKey::from_bytes(&self.seed).verifying_key().to_bytes()).into_string() == self.view.address
    }

    pub(crate) fn copy(&self) -> Self {
        Self { view: self.view.clone(), seed: self.seed.clone() }
    }
}

impl Vault {
    pub fn new(path: PathBuf) -> Self {
        Self { path, seen: None, open: None, guard: None }
    }

    /// Keeps each vault's last save counter in the file `seen`, which should live in another
    /// folder than the vault file, so an old vault file that comes back is noticed.
    pub fn remembering(mut self, seen: PathBuf) -> Self {
        self.seen = Some(seen);
        self
    }

    /// Compares the file with its own state record and with this PC's memory. Returns what was
    /// found and the highest save counter known.
    ///
    /// The third value is the waiting records the state record names, or None when there is no
    /// readable state record to say.
    fn assess(&self, file: &VaultFile, key: &[u8; 32]) -> (Opened, u64, Option<Vec<String>>) {
        let seen = seen(&self.seen, &file.vault_id);
        let top = seen.unwrap_or(0);
        let Some(sealed) = &file.state else {
            // No record: a file from before 0.3.2, unless this PC has seen this vault with one,
            // or the file holds waiting finds (those came with 0.4.0, long after the record).
            let changed = seen.is_some() || !file.waiting.is_empty();
            return (if changed { Opened::Changed } else { Opened::Open }, top, None);
        };
        let state = unseal(key, &aad(&file.vault_id, "state"), sealed).and_then(|p| serde_json::from_slice::<State>(&p).ok());
        match state {
            None => (Opened::Changed, top, None),
            // An older save says so first, whatever else was done to it since: a key added under
            // the unanswered warning, a password set again (`recover`).
            Some(s) if s.n < top => (Opened::Older, top, Some(s.waiting)),
            Some(s) if s.ids != fingerprint(file) || s.waiting != waiting_ids(file) || (!s.wraps.is_empty() && s.wraps != wraps(file)) => {
                (Opened::Changed, s.n, Some(s.waiting))
            }
            Some(s) => (Opened::Open, s.n, Some(s.waiting)),
        }
    }

    /// Writes the file with a fresh state record: the next save counter, the fingerprint of the
    /// keys in it now and the waiting records it holds. This PC remembers the counter. Returns
    /// the SHA-256 of the file as written.
    fn stamp(path: &Path, seen: &Option<PathBuf>, o: &mut Open) -> Result<[u8; 32], String> {
        let n = o.counter.checked_add(1).ok_or("The vault save counter is full.")?;
        let state = State { n, ids: fingerprint(&o.file), waiting: waiting_ids(&o.file), wraps: wraps(&o.file) };
        let plain = serde_json::to_vec(&state).expect("plain data always serializes");
        let old = o.file.state.replace(seal(&o.key, &aad(&o.file.vault_id, "state"), &plain));
        // A failed acceptance must not leave a fresh stamp for a later flush to write.
        let written = match Self::replace(path, o) {
            Ok(written) => written,
            Err(e) => {
                o.file.state = old;
                return Err(e);
            }
        };
        o.counter = n;
        remember(seen, &o.file.vault_id, Some(n));
        Ok(written)
    }

    /// A vault that opened without a warning: a file from before 0.3.2 gets its state record, and
    /// this PC's memory catches up with a file that is ahead of it (a vault moved from another PC).
    fn settle(&mut self) {
        let Some(o) = &mut self.open else { return };
        if o.file.state.is_none() {
            let _ = Self::stamp(&self.path, &self.seen, o);
        } else if seen(&self.seen, &o.file.vault_id) != Some(o.counter) {
            remember(&self.seen, &o.file.vault_id, Some(o.counter));
        }
    }

    /// The user looked at an `Older` or `Changed` warning and keeps this file: it becomes the
    /// current save.
    pub fn accept(&mut self) -> Result<(), String> {
        let o = self.open.as_mut().ok_or("The vault is locked.")?;
        // Entries that did not open are set apart, so they are warned about once and not forever.
        let whole: HashSet<&str> = o.entries.iter().map(|s| s.id.as_str()).collect();
        let mut moved = Vec::new();
        let old_len = o.file.damaged.len();
        for (i, fe) in std::mem::take(&mut o.file.entries).into_iter().enumerate() {
            if whole.contains(fe.id.as_str()) {
                o.file.entries.push(fe);
            } else {
                moved.push(i);
                o.file.damaged.push(fe);
            }
        }
        if let Err(e) = Self::stamp(&self.path, &self.seen, o) {
            for (i, fe) in moved.into_iter().zip(o.file.damaged.drain(old_len..)) {
                o.file.entries.insert(i, fe);
            }
            return Err(e);
        }
        // Only once the file really is the current save.
        o.pending = false;
        o.unsaved = 0;
        o.saved_at = Some(Instant::now());
        Ok(())
    }

    pub fn status(&self) -> &'static str {
        if self.open.is_some() {
            "open"
        } else if self.path.exists() {
            "locked"
        } else {
            "none"
        }
    }

    /// The vault file and its SHA-256.
    fn read(&self) -> Result<(VaultFile, [u8; 32]), String> {
        let text = fs::read(&self.path).map_err(|e| format!("Could not read the vault file: {e}"))?;
        let file: VaultFile = serde_json::from_slice(&text).map_err(|_| "The vault file is damaged.")?;
        if (file.format != FORMAT && file.format != FORMAT_WAITING) || file.kdf.alg != "argon2id" {
            return Err("This vault file was made by a newer version of VanityVault.".into());
        }
        // Settings no version of the app writes: a file that asks for a gigabyte and more would
        // only bring the app down.
        let k = &file.kdf;
        if !(1..=MAX_KDF_MEMORY_KIB).contains(&k.m_kib) || !(1..=10).contains(&k.t) || !(1..=4).contains(&k.p) {
            return Err("The vault file is damaged.".into());
        }
        Ok((file, Sha256::digest(&text).into()))
    }

    /// The file's bytes. A virus scanner or a sync tool can hold it for a moment: a few tries, as
    /// in `write`.
    fn look(path: &Path) -> std::io::Result<Vec<u8>> {
        let mut tries = 0;
        loop {
            match fs::read(path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound && tries < 9 => {
                    tries += 1;
                    std::thread::sleep(Duration::from_millis(100));
                }
                read => return read,
            }
        }
    }

    /// `bytes`, if they are a later save of the open vault (made on another PC and brought here by
    /// a sync tool) and hold every key that is open here, with that save's number. The number alone
    /// is not enough: two PCs can each have saved since they last met, and then the higher one
    /// lacks what the other found. A file like that is not `later`, and both are kept.
    fn later(bytes: &[u8], o: &Open) -> Option<(VaultFile, u64)> {
        let f = serde_json::from_slice::<VaultFile>(bytes).ok().filter(|f| f.vault_id == o.file.vault_id)?;
        let plain = unseal(&o.key, &aad(&f.vault_id, "state"), f.state.as_ref()?)?;
        let n = serde_json::from_slice::<State>(&plain).ok()?.n;
        let same_recovery = f.key_by_recovery.nonce == o.file.key_by_recovery.nonce && f.key_by_recovery.ct == o.file.key_by_recovery.ct;
        if n <= o.counter || (o.renewed && !same_recovery) {
            return None;
        }
        let (theirs, _) = Self::load_entries(&f, &o.key);
        let theirs: HashSet<&str> = theirs.iter().map(|s| s.entry.view.address.as_str()).collect();
        o.entries.iter().all(|s| theirs.contains(s.entry.view.address.as_str())).then_some((f, n))
    }

    /// Whether the open vault, with nothing unsaved, has to be written again because its file is
    /// gone or another one is there. Not when that one is a later save of this same vault: then
    /// it is the open vault that is behind.
    fn pushed_out(path: &Path, o: &Open) -> bool {
        // Under an unanswered warning the file is the user's to decide on.
        if o.pending {
            return false;
        }
        match Self::look(path) {
            Ok(bytes) => o.written.is_some_and(|w| Sha256::digest(&bytes)[..] != w[..]) && Self::later(&bytes, o).is_none(),
            Err(e) => e.kind() == std::io::ErrorKind::NotFound,
        }
    }

    /// Takes over a later save of the open vault from the file, if one is there. Only for a vault
    /// with nothing unsaved. False when that save would open with a warning: it is left alone.
    fn catch_up(&mut self) -> bool {
        let Some(o) = &self.open else { return true };
        let Some((_, n)) = Self::look(&self.path).ok().and_then(|bytes| Self::later(&bytes, o)) else { return true };
        let Ok((file, written)) = self.read() else { return false };
        let (entries, damaged) = Self::load_entries(&file, &o.key);
        let (found, counter, _) = self.assess(&file, &o.key);
        if damaged || found != Opened::Open || counter < n {
            return false;
        }
        let Some(o) = &mut self.open else { return true };
        (o.file, o.written, o.entries, o.counter) = (file, Some(written), entries, counter);
        true
    }

    /// Writes the open vault over the file it last read or wrote. If another file is there now
    /// (a vault from another PC, a backup put back, a sync tool), that one may be the only copy
    /// of somebody's keys: it is moved aside under a new name first, never overwritten.
    fn replace(path: &Path, o: &mut Open) -> Result<[u8; 32], String> {
        let written = Self::write(path, &o.file, || {
            match Self::look(path) {
                Ok(bytes) if !o.written.is_some_and(|w| Sha256::digest(&bytes)[..] == w[..]) => {
                    Self::put_aside(path, "replaced")?;
                }
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(format!("Could not save the vault file: {e}")),
                _ => {}
            }
            Ok(())
        })?;
        o.written = Some(written);
        Ok(written)
    }

    /// Renames the vault file to `vault.<why>-<time>.json`, next to where it was.
    fn put_aside(path: &Path, why: &str) -> Result<PathBuf, String> {
        let ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis());
        let err = |e: std::io::Error| format!("Could not move the vault file aside: {e}");
        let mut at = ms;
        loop {
            let to = path.with_file_name(format!("vault.{why}-{at}.json"));
            // Reserve the name. A repeated timestamp must never replace a previous backup.
            match fs::File::create_new(&to) {
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => at += 1,
                Err(e) => return Err(err(e)),
                Ok(reserved) => {
                    drop(reserved);
                    if let Err(e) = fs::rename(path, &to) {
                        let _ = fs::remove_file(&to);
                        return Err(err(e));
                    }
                    return Ok(to);
                }
            }
        }
    }

    /// For someone who has lost both the password and the recovery key: the vault file is moved
    /// aside, so a new vault can be made. Nothing is deleted, so it needs no password: a program
    /// or person at this PC could rename the file just as well. Returns the file's new place.
    pub fn set_aside(&mut self) -> Result<PathBuf, String> {
        if self.open.is_some() {
            return Err("The vault is open.".into());
        }
        if self.guard.is_some() {
            return Err("Stop the hunt first: its finds belong to this vault.".into());
        }
        Self::put_aside(&self.path, "set-aside")
    }

    /// Writes to a temporary file first and then swaps it in, so a crash can't leave half a vault.
    /// Finish the temporary file before moving another file aside. Recheck the destination
    /// on each rename attempt in case a sync tool changed it while we waited.
    fn write(path: &Path, file: &VaultFile, before_swap: impl Fn() -> Result<(), String>) -> Result<[u8; 32], String> {
        let err = |e: std::io::Error| format!("Could not save the vault file: {e}");
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir).map_err(err)?;
        }
        let bytes = serde_json::to_vec_pretty(file).expect("the vault file always serializes");
        let tmp = path.with_extension("tmp");
        let mut f = fs::File::create(&tmp).map_err(err)?;
        let staged = f.write_all(&bytes).and_then(|()| f.sync_all()).map_err(err);
        drop(f);
        let result = staged.and_then(|()| {
            let mut tries = 0;
            loop {
                before_swap()?;
                match fs::rename(&tmp, path) {
                    Ok(()) => return Ok(Sha256::digest(&bytes).into()),
                    Err(e) if tries >= 9 => return Err(err(e)),
                    Err(_) => {
                        tries += 1;
                        std::thread::sleep(Duration::from_millis(100));
                    }
                }
            }
        });
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result
    }

    /// The file's keys, and whether any of them could not be read. One bad entry must not keep
    /// the user from the good ones.
    fn load_entries(file: &VaultFile, key: &[u8; 32]) -> (Vec<Stored>, bool) {
        let entries: Vec<Stored> = file
            .entries
            .iter()
            .filter_map(|fe| {
                let plain = unseal(key, &aad(&file.vault_id, &format!("entry/{}", fe.id)), &fe.sealed)?;
                Some(Stored { id: fe.id.clone(), entry: Entry::from_plain(&plain)? })
            })
            .collect();
        let damaged = entries.len() < file.entries.len();
        (entries, damaged)
    }

    /// Makes a new vault and returns the recovery key, which is shown once and never stored.
    pub fn create(&mut self, password: &str, kdf: Kdf) -> Result<String, String> {
        if self.path.exists() {
            return Err("A vault already exists on this PC.".into());
        }
        if !strength(password).ok {
            return Err("That password is too easy to guess. Use a longer phrase.".into());
        }
        let vault_id = hex(&random::<8>());
        let kdf = KdfFile { alg: "argon2id".into(), m_kib: kdf.m_kib, t: kdf.t, p: kdf.p, salt: B64.encode(random::<16>()) };
        let kek = derive(&master_key(password, &kdf)?[..], "vanityvault/v1/kek");
        let key = Secret::random();
        let recovery = Zeroizing::new(random::<RECOVERY_BYTES>());
        let file = VaultFile {
            format: FORMAT,
            key_by_password: seal(&kek, &aad(&vault_id, "key/password"), &key[..]),
            key_by_recovery: seal(&derive(&recovery[..], "vanityvault/v1/recovery"), &aad(&vault_id, "key/recovery"), &key[..]),
            vault_id,
            kdf,
            entries: Vec::new(),
            cloud: None,
            local_only: None,
            state: None,
            waiting: Vec::new(),
            damaged: Vec::new(),
        };
        let mut o = Open { file, key, entries: Vec::new(), unsaved: 0, saved_at: None, counter: 0, written: None, pending: false, renewed: false };
        Self::stamp(&self.path, &self.seen, &mut o)?;
        // A hunt still holding finds, its vault file gone from under it, hands them to this vault.
        self.opened(o, Opened::Open, Some(&[]), false);
        Ok(recovery_text(&recovery))
    }

    pub fn unlock(&mut self, password: &str) -> Result<Opened, String> {
        // Opening a vault that is open replaces it: what it has not written yet goes first.
        self.flush_open()?;
        // Best effort: what a hunt could not write is still in memory and joins the vault below.
        let _ = self.write_waiting();
        let (file, written) = self.read()?;
        let kek = derive(&master_key(password, &file.kdf)?[..], "vanityvault/v1/kek");
        let key = unseal(&kek, &aad(&file.vault_id, "key/password"), &file.key_by_password)
            .and_then(|k| to_secret(&k))
            .ok_or("Wrong password.")?;
        let (entries, damaged) = Self::load_entries(&file, &key);
        let (found, counter, expected) = self.assess(&file, &key);
        let found = if damaged && found != Opened::Older { Opened::Damaged } else { found };
        Ok(self.opened(Open { file, key, entries, unsaved: 0, saved_at: None, counter, written: Some(written), pending: false, renewed: false }, found, expected.as_deref(), false))
    }

    /// The last step of opening the vault: the finds of hunts that ran while it was locked join it.
    ///
    /// The hunt that is running now hands over its finds from memory. Of the records in the file,
    /// only the ones the state record names (`expected`) are taken: any other was put there
    /// later, perhaps an old one that was taken long ago, and is left out. Without a readable
    /// state record (None) nothing says which to expect, so every record the vault key opens is
    /// taken, and the opening is a `Changed` one anyway. A record or a find that is unexpected,
    /// can't be opened, isn't the key of its address, or is missing from the end of its list
    /// turns a clean opening into `Changed`.
    ///
    /// With a warning (that one, or one from `assess`) the file is left as it is until the user
    /// accepts, with one exception: finds that came from the hunt's memory exist nowhere else,
    /// so they count as unsaved, and locking the vault writes them (without a new state record,
    /// so the warning stays). `rewritten`: the file was just written with a new password, so
    /// its state record is due.
    fn opened(&mut self, mut o: Open, found: Opened, expected: Option<&[String]>, rewritten: bool) -> Opened {
        let vault_id = o.file.vault_id.clone();
        let mut dirty = rewritten || !o.file.waiting.is_empty();
        let mut wrong = 0;
        // From here on the hunt, if one is still running, puts its finds straight into the vault.
        if let Some(g) = self.guard.take() {
            dirty = true;
            // The file's copy of this record is the same one, or an earlier save of it.
            o.file.waiting.retain(|w| w.id != g.id);
            if let Some(w) = g.file.waiting.iter().find(|w| w.id == g.id) {
                wrong += Self::take_finds(&mut o, &g.file.vault_id, w, &g.key);
                // Whatever of these the file did not have yet is only here now.
                o.unsaved += w.finds.len();
            }
        }
        let waiting = std::mem::take(&mut o.file.waiting);
        // No waiting finds in it any more: an older version may read it again.
        o.file.format = FORMAT;
        for w in waiting {
            let named = expected.is_none_or(|ids| ids.contains(&w.id));
            let key = named.then(|| unseal(&o.key, &aad(&vault_id, &format!("waiting/{}/key", w.id)), &w.key).and_then(|k| to_secret(&k))).flatten();
            match key {
                Some(key) => wrong += Self::take_finds(&mut o, &vault_id, &w, &key),
                None => wrong += 1,
            }
        }
        let found = if found == Opened::Open && wrong > 0 { Opened::Changed } else { found };
        o.pending = found != Opened::Open;
        if found == Opened::Open && dirty {
            // Counted as unsaved until the write below has worked: if it fails, the next save,
            // or the lock, tries again.
            o.unsaved += 1;
        }
        self.open = Some(o);
        if found == Opened::Open {
            if dirty {
                if let Some(o) = &mut self.open {
                    let _ = Self::save(&self.path, &self.seen, o);
                }
            } else {
                self.settle();
            }
        }
        found
    }

    /// Moves the finds of one waiting record into the open vault, in memory. `key` is the
    /// record's own key and `vault_id` the vault it was made under. Returns how many things were
    /// wrong: a find that can't be opened or isn't the key of its address, or a count that is off.
    fn take_finds(o: &mut Open, vault_id: &str, w: &Waiting, key: &[u8; 32]) -> usize {
        let role = |what: &str| aad(vault_id, &format!("waiting/{}/{what}", w.id));
        let count = unseal(key, &role("count"), &w.count).and_then(|c| String::from_utf8(c.to_vec()).ok()).and_then(|c| c.parse::<usize>().ok());
        let mut wrong = usize::from(count != Some(w.finds.len()));
        for (n, sealed) in w.finds.iter().enumerate() {
            match unseal(key, &role(&format!("find/{n}")), sealed).and_then(|p| Entry::from_plain(&p)).filter(Entry::is_consistent) {
                Some(entry) => {
                    Self::put(o, entry);
                }
                None => wrong += 1,
            }
        }
        wrong
    }

    /// Puts a key into the open vault, in memory. False when the vault already has that address.
    fn put(o: &mut Open, entry: Entry) -> bool {
        if o.entries.iter().any(|s| s.entry.view.address == entry.view.address) {
            return false;
        }
        let id = hex(&random::<8>());
        let sealed = seal(&o.key, &aad(&o.file.vault_id, &format!("entry/{id}")), &entry.plain());
        o.file.entries.push(FileEntry { id: id.clone(), sealed });
        o.entries.push(Stored { id, entry });
        true
    }

    /// Locks the vault under a running hunt. The vault key and every decrypted secret are
    /// forgotten, as in `lock`. The hunt keeps a one-off key, new for this stretch, that locks
    /// its coming finds into the file's `waiting` list and opens nothing else.
    ///
    /// An error leaves one of two states, which `status` tells apart:
    /// - still open: the vault file could not be written, and locking would lose keys. The
    ///   caller tries again later.
    /// - locked, with no place for the hunt's finds: an `Older` or `Changed` warning was still
    ///   unanswered (the hunt's record would need a new state record, which would erase the
    ///   warning). The hunt must be stopped.
    pub fn lock_for_hunt(&mut self) -> Result<(), String> {
        if self.open.is_none() {
            return Ok(());
        }
        self.flush().map_err(|e| format!("The vault is still open, so that no key is lost: {e}"))?;
        let Some(o) = self.open.as_mut() else { return Ok(()) };
        if o.pending {
            self.open = None;
            return Err("The vault was locked before its warning was answered.".into());
        }
        // The hunt's record is about to be written into the file: into the newest save there is.
        if !self.catch_up() {
            self.open = None;
            return Err("The vault file was changed by another program, so the vault was locked.".into());
        }
        let Some(o) = self.open.as_mut() else { return Ok(()) };
        let id = hex(&random::<8>());
        let key = Secret::random();
        let role = |what: &str| aad(&o.file.vault_id, &format!("waiting/{id}/{what}"));
        let (wrapped, count) = (seal(&o.key, &role("key"), &key[..]), seal(&key, &role("count"), b"0"));
        o.file.waiting.push(Waiting { id: id.clone(), key: wrapped, count, finds: Vec::new() });
        o.file.format = FORMAT_WAITING;
        // Written while the vault key is still here: the state record names the new record.
        let written = match Self::stamp(&self.path, &self.seen, o) {
            Ok(written) => written,
            Err(e) => {
                o.file.waiting.pop();
                if o.file.waiting.is_empty() {
                    o.file.format = FORMAT;
                }
                return Err(format!("The vault is still open, so that no key is lost: {e}"));
            }
        };
        let o = self.open.take().expect("the vault was open a moment ago");
        self.guard = Some(Guard { file: o.file, id, key, unsaved: 0, saved_at: Some(Instant::now()), written });
        // What is left of `o`, the vault key and the secrets, is dropped and wiped here.
        Ok(())
    }

    /// True when a hunt under the locked vault holds finds that are not in the file yet. They
    /// are not lost: they are written at the next chance, or join the vault at the next unlock.
    pub fn holding(&self) -> bool {
        self.guard.as_ref().is_some_and(|g| g.unsaved > 0)
    }

    /// True when the vault, open or locked under a hunt, holds keys that are not in the file yet.
    /// They are written at the next chance.
    pub fn unwritten(&self) -> bool {
        self.holding() || self.open.as_ref().is_some_and(|o| o.unsaved > 0)
    }

    /// True while a hunt's one-off key is held: the hunt runs under the locked vault, or it has
    /// ended with finds that could not be written yet.
    pub fn guarding(&self) -> bool {
        self.guard.is_some()
    }

    /// The hunt under a locked vault is over: its last finds are written and its key forgotten.
    /// If they can't be written, the key is kept, so the next unlock still gets them from memory.
    pub fn end_hunt(&mut self) -> Result<(), String> {
        let written = self.write_waiting();
        if self.guard.as_ref().is_some_and(|g| g.unsaved == 0) {
            self.guard = None;
        }
        written
    }

    /// Locks one find of a hunt that runs under a locked vault. `soon` lets it wait for the next
    /// write when the file was written less than `SAVE_GAP` ago, as `add_soon` does. On an error
    /// the find is not lost: it stays in memory, locked, for the next write or the next unlock.
    fn keep_waiting(path: &Path, g: &mut Guard, entry: &Entry, soon: bool) -> Result<(), String> {
        let (vault_id, id) = (g.file.vault_id.clone(), g.id.clone());
        let role = |what: &str| aad(&vault_id, &format!("waiting/{id}/{what}"));
        let w = g.file.waiting.iter_mut().find(|w| w.id == id).ok_or("The vault is locked.")?;
        let n = w.finds.len();
        w.finds.push(seal(&g.key, &role(&format!("find/{n}")), &entry.plain()));
        w.count = seal(&g.key, &role("count"), (n + 1).to_string().as_bytes());
        g.unsaved += 1;
        if soon && g.saved_at.is_some_and(|t| t.elapsed() < SAVE_GAP) {
            return Ok(());
        }
        Self::write_guard(path, g)
    }

    /// Writes the file of a hunt under a locked vault, but only over the file that hunt wrote
    /// last. If another file is there now (a backup put back, a sync tool), the hunt leaves it
    /// alone and keeps its finds in memory for the next unlock.
    fn write_guard(path: &Path, g: &mut Guard) -> Result<(), String> {
        g.written = Self::write(path, &g.file, || {
            let ours = fs::read(path).ok().is_some_and(|bytes| Sha256::digest(&bytes)[..] == g.written[..]);
            if !ours {
                return Err("The vault file was changed while the vault was locked, so the hunt is not writing to it. Unlock the vault and its finds join it.".into());
            }
            Ok(())
        })?;
        g.unsaved = 0;
        g.saved_at = Some(Instant::now());
        Ok(())
    }

    /// Writes the finds of a locked hunt that are still waiting for the file, if any.
    fn write_waiting(&mut self) -> Result<(), String> {
        match &mut self.guard {
            Some(g) if g.unsaved > 0 => Self::write_guard(&self.path, g),
            _ => Ok(()),
        }
    }

    /// Makes a new recovery key for the open vault and returns it, to be shown once. The old one no
    /// longer opens this file. (The vault key stays: an earlier copy of the file still opens with
    /// the old recovery key, as with an old password.)
    pub fn renew_recovery(&mut self, password: &str) -> Result<String, String> {
        self.check(password)?;
        let o = self.open.as_mut().ok_or("The vault is locked.")?;
        if o.pending {
            return Err("Lock the vault and answer its warning first.".into());
        }
        let recovery = Zeroizing::new(random::<RECOVERY_BYTES>());
        let sealed = seal(&derive(&recovery[..], "vanityvault/v1/recovery"), &aad(&o.file.vault_id, "key/recovery"), &o.key[..]);
        let old = std::mem::replace(&mut o.file.key_by_recovery, sealed);
        if let Err(e) = Self::commit(&self.path, &self.seen, o) {
            // Nobody gets to see the new key, so the old one has to stay the one that works.
            o.file.key_by_recovery = old;
            return Err(e);
        }
        o.renewed = true;
        Ok(recovery_text(&recovery))
    }

    /// Opens the vault with the recovery key and sets a new password. The recovery key stays valid.
    pub fn recover(&mut self, recovery_key: &str, new_password: &str, kdf: Kdf) -> Result<Opened, String> {
        self.flush_open()?;
        let _ = self.write_waiting();
        let (mut file, written) = self.read()?;
        let recovery = recovery_bytes(recovery_key).ok_or("That is not a valid recovery key. It has 32 letters and digits.")?;
        let key = unseal(&derive(&recovery[..], "vanityvault/v1/recovery"), &aad(&file.vault_id, "key/recovery"), &file.key_by_recovery)
            .and_then(|k| to_secret(&k))
            .ok_or("That recovery key does not open this vault.")?;
        if !strength(new_password).ok {
            return Err("That password is too easy to guess. Use a longer phrase.".into());
        }
        let (entries, damaged) = Self::load_entries(&file, &key);
        // The new password goes into the file as it is: its state record stays for `accept`.
        let (opened, counter, expected) = self.assess(&file, &key);
        let opened = if damaged && opened != Opened::Older { Opened::Damaged } else { opened };
        file.kdf = KdfFile { alg: "argon2id".into(), m_kib: kdf.m_kib, t: kdf.t, p: kdf.p, salt: B64.encode(random::<16>()) };
        let kek = derive(&master_key(new_password, &file.kdf)?[..], "vanityvault/v1/kek");
        file.key_by_password = seal(&kek, &aad(&file.vault_id, "key/password"), &key[..]);
        let mut o = Open { file, key, entries, unsaved: 0, saved_at: None, counter, written: Some(written), pending: false, renewed: false };
        Self::replace(&self.path, &mut o)?;
        Ok(self.opened(o, opened, expected.as_deref(), true))
    }

    /// True when `password` is this vault's password. Changes nothing.
    ///
    /// An open vault is checked against itself: the password must unwrap the very key the vault
    /// is open with, from the copy of the file read when it was opened. The file on disk is not
    /// asked, so swapping it for another vault does not get another password accepted. A locked
    /// vault has only the file to check against.
    pub fn check(&self, password: &str) -> Result<(), String> {
        let wrong = || "Wrong vault password.".to_string();
        let Some(o) = &self.open else {
            let (file, _) = self.read()?;
            let kek = derive(&master_key(password, &file.kdf)?[..], "vanityvault/v1/kek");
            return unseal(&kek, &aad(&file.vault_id, "key/password"), &file.key_by_password).map(|_| ()).ok_or_else(wrong);
        };
        let kek = derive(&master_key(password, &o.file.kdf)?[..], "vanityvault/v1/kek");
        let key = unseal(&kek, &aad(&o.file.vault_id, "key/password"), &o.file.key_by_password).ok_or_else(wrong)?;
        // Compared without stopping at the first difference.
        let same = key.len() == 32 && key.iter().zip(o.key.iter()).fold(0u8, |d, (a, b)| d | (a ^ b)) == 0;
        same.then_some(()).ok_or_else(wrong)
    }

    /// Deletes the vault file for good, after checking the password. Afterwards a new vault can
    /// be made.
    pub fn destroy(&mut self, password: &str) -> Result<(), String> {
        self.check(password)?;
        // A sync tool may have put a different file here since the user opened this one.
        let (vault_id, expected) = match (&self.open, &self.guard) {
            (Some(o), _) => (o.file.vault_id.clone(), o.written),
            (_, Some(g)) => (g.file.vault_id.clone(), Some(g.written)),
            _ => (self.read()?.0.vault_id, None),
        };
        if let Some(expected) = expected {
            let bytes = Self::look(&self.path).map_err(|e| format!("Could not check the vault file: {e}"))?;
            if Sha256::digest(bytes)[..] != expected[..] {
                return Err("The vault file changed. Nothing was deleted from this PC. Check the file and reopen the vault first.".into());
            }
        }
        // A filesystem error must leave the vault and any waiting finds available for retry.
        fs::remove_file(&self.path).map_err(|e| format!("Could not delete the vault file: {e}"))?;
        self.open = None;
        self.guard = None;
        remember(&self.seen, &vault_id, None);
        Ok(())
    }

    /// Writes the open vault to its file. Every waiting key goes with it.
    ///
    /// Whatever the caller changed counts as unsaved until the write has worked. If it fails,
    /// the change is still in the open vault, and the next save, the lock or closing the app
    /// tries again (`flush`).
    fn save(path: &Path, seen: &Option<PathBuf>, o: &mut Open) -> Result<(), String> {
        o.unsaved = o.unsaved.max(1);
        Self::commit(path, seen, o)
    }

    /// A caller that rolls its change back on failure uses this directly. Only changes that
    /// were already waiting before the attempt should still be marked as unsaved.
    fn commit(path: &Path, seen: &Option<PathBuf>, o: &mut Open) -> Result<(), String> {
        if o.pending {
            // An unanswered warning stays: the old state record no longer fits the file, so the
            // next opening warns again.
            Self::replace(path, o)?;
        } else {
            Self::stamp(path, seen, o)?;
        }
        o.unsaved = 0;
        o.saved_at = Some(Instant::now());
        Ok(())
    }

    /// Forgets the vault key and every decrypted secret, after writing any keys still waiting.
    ///
    /// If those keys can't be written, the vault is NOT locked and the error says so: locking
    /// would throw away keys that exist nowhere else. The caller tries again (the idle lock does
    /// every few seconds). A hunt's one-off key is forgotten too, unless it still holds finds
    /// that could not be written.
    pub fn lock(&mut self) -> Result<(), String> {
        self.flush().map_err(|e| format!("The vault is still open, so that no key is lost: {e}"))?;
        self.open = None;
        if self.guard.as_ref().is_some_and(|g| g.unsaved == 0) {
            self.guard = None;
        }
        Ok(())
    }

    /// What the vault remembers of its VanityCloud account: "name", or "name/mark" (0.4.0 on).
    fn cloud(&self) -> Option<String> {
        let o = self.open.as_ref()?;
        let plain = unseal(&o.key, &aad(&o.file.vault_id, "cloud"), o.file.cloud.as_ref()?)?;
        String::from_utf8(plain.to_vec()).ok()
    }

    /// The VanityCloud username this vault remembers, if any (and if the vault is open).
    pub fn cloud_account(&self) -> Option<String> {
        let cloud = self.cloud()?;
        Some(cloud.split('/').next().unwrap_or_default().to_string())
    }

    /// The mark of the remembered account's key (`Backup::mark`), which tells that account from
    /// another one made later under the same name. None for a vault that remembered its account
    /// before 0.4.0.
    pub fn cloud_mark(&self) -> Option<String> {
        let cloud = self.cloud()?;
        cloud.split_once('/').map(|(_, mark)| mark.to_string())
    }

    /// Remembers this vault's VanityCloud account, by username and mark, or forgets it with
    /// None. Writes the file. (A username has no "/" in it.)
    pub fn set_cloud_account(&mut self, account: Option<(&str, &str)>) -> Result<(), String> {
        let path = self.path.clone();
        let before = self.cloud();
        let o = self.open.as_mut().ok_or("The vault is locked.")?;
        let now = account.map(|(name, mark)| format!("{name}/{mark}"));
        // Signing in to the account it already remembers changes nothing, so nothing is written.
        if before == now && now.is_some() == o.file.cloud.is_some() {
            return Ok(());
        }
        // "This PC only" is about one account's backup: a key taken out of that one. When the
        // account is forgotten, deleted or another one takes its place, the marks go, or a new
        // account's automatic backup would leave those keys out for good.
        if before != now {
            o.file.local_only = None;
        }
        o.file.cloud = now.map(|text| seal(&o.key, &aad(&o.file.vault_id, "cloud"), text.as_bytes()));
        Self::save(&path, &self.seen, o)
    }

    /// A local-only forget can be retried. If saving fails, preserve the account and
    /// its exclusions. A completed server-side deletion still uses set_cloud_account.
    pub fn forget_cloud_account(&mut self) -> Result<(), String> {
        let o = self.open.as_mut().ok_or("The vault is locked.")?;
        let account = o.file.cloud.take();
        let marks = o.file.local_only.take();
        if let Err(e) = Self::commit(&self.path, &self.seen, o) {
            o.file.cloud = account;
            o.file.local_only = marks;
            return Err(e);
        }
        Ok(())
    }

    /// The keys the user took out of VanityCloud on purpose while keeping them on this PC.
    /// Automatic backup does not send these again. Empty while the vault is locked.
    pub fn local_only(&self) -> HashSet<String> {
        self.open.as_ref().map(Self::marks).unwrap_or_default()
    }

    fn marks(o: &Open) -> HashSet<String> {
        let plain = o.file.local_only.as_ref().and_then(|s| unseal(&o.key, &aad(&o.file.vault_id, "local-only"), s));
        let text = plain.and_then(|p| String::from_utf8(p.to_vec()).ok()).unwrap_or_default();
        text.lines().map(str::to_string).collect()
    }

    fn set_marks(o: &mut Open, marks: &HashSet<String>) {
        let mut list: Vec<&str> = marks.iter().map(String::as_str).collect();
        list.sort_unstable();
        o.file.local_only = (!list.is_empty()).then(|| seal(&o.key, &aad(&o.file.vault_id, "local-only"), list.join("\n").as_bytes()));
    }

    /// Marks these keys as "this PC only" (`on`), or takes the mark off again. Only keys that
    /// are in the vault get a mark. Writes the file if anything changed.
    pub fn set_local_only(&mut self, addresses: &[String], on: bool) -> Result<(), String> {
        let path = self.path.clone();
        let o = self.open.as_mut().ok_or("The vault is locked.")?;
        let before = Self::marks(o);
        let mut marks = before.clone();
        for a in addresses {
            if !on {
                marks.remove(a);
            } else if o.entries.iter().any(|s| &s.entry.view.address == a) {
                marks.insert(a.clone());
            }
        }
        if marks == before {
            return Ok(());
        }
        let previous = o.file.local_only.take();
        Self::set_marks(o, &marks);
        if let Err(e) = Self::commit(&path, &self.seen, o) {
            o.file.local_only = previous;
            return Err(e);
        }
        Ok(())
    }

    pub fn list(&self) -> Vec<EntryView> {
        self.open.iter().flat_map(|o| o.entries.iter().rev().map(|s| s.entry.view.clone())).collect()
    }

    pub fn add(&mut self, entry: Entry) -> Result<(), String> {
        let path = self.path.clone();
        if let (None, Some(g)) = (&self.open, &mut self.guard) {
            return Self::keep_waiting(&path, g, &entry, false);
        }
        let o = self.open.as_mut().ok_or("The vault is locked.")?;
        if !Self::put(o, entry) {
            return Ok(());
        }
        Self::save(&path, &self.seen, o)
    }

    /// Like `add`, for hunt list finds, which can come hundreds at a time. The key is in the open
    /// vault at once. The file is written at once too, unless it was written less than
    /// `SAVE_GAP` ago: then the key waits, in memory only, for `save_due`, `flush` or any other
    /// change to the vault. A crash in that time loses the waiting keys, which nobody has used yet.
    pub fn add_soon(&mut self, entry: Entry) -> Result<(), String> {
        let path = self.path.clone();
        if let (None, Some(g)) = (&self.open, &mut self.guard) {
            return Self::keep_waiting(&path, g, &entry, true);
        }
        let o = self.open.as_mut().ok_or("The vault is locked.")?;
        if !Self::put(o, entry) {
            return Ok(());
        }
        o.unsaved += 1;
        if o.saved_at.is_some_and(|t| t.elapsed() < SAVE_GAP) {
            return Ok(());
        }
        Self::save(&path, &self.seen, o)
    }

    /// Writes the waiting keys, if there are any and the last save is `SAVE_GAP` or more ago.
    /// A running hunt calls this a few times a second.
    pub fn save_due(&mut self) -> Result<(), String> {
        match &mut self.open {
            Some(o) if o.unsaved > 0 && !o.saved_at.is_some_and(|t| t.elapsed() < SAVE_GAP) => Self::save(&self.path, &self.seen, o),
            Some(_) => Ok(()),
            None if self.guard.as_ref().is_some_and(|g| !g.saved_at.is_some_and(|t| t.elapsed() < SAVE_GAP)) => self.write_waiting(),
            None => Ok(()),
        }
    }

    /// Writes what the open vault has not written yet. Nothing to do for a locked one.
    fn flush_open(&mut self) -> Result<(), String> {
        match &mut self.open {
            Some(o) if o.unsaved > 0 => Self::save(&self.path, &self.seen, o),
            _ => Ok(()),
        }
    }

    /// Writes the waiting keys now, if there are any. The lock and closing the app call this last,
    /// so it also looks at the file: if a sync or backup tool has put another one there, or taken
    /// it away, the open vault may be the only place left with the newest keys, and is written
    /// again (`pushed_out`). (Not under an unanswered warning: the user may be the one who changed it.)
    pub fn flush(&mut self) -> Result<(), String> {
        match &mut self.open {
            Some(o) if o.unsaved > 0 || Self::pushed_out(&self.path, o) => Self::save(&self.path, &self.seen, o),
            Some(_) => Ok(()),
            None => self.write_waiting(),
        }
    }

    /// Adds several keys with one write of the file, for a restore from the backup. Keys already
    /// in the vault are passed over. Returns how many were new.
    ///
    /// Ok means every one of these keys is in the file. If the write fails, the new ones are taken
    /// out again: the backup still has them, and trying once more adds, writes and counts them
    /// from the start. A key that was already here but still waited for a write is written too.
    pub fn add_many(&mut self, entries: Vec<Entry>) -> Result<usize, String> {
        let path = self.path.clone();
        let o = self.open.as_mut().ok_or("The vault is locked.")?;
        // New keys go last in both lists, so the old lengths are the way back.
        let (live, filed) = (o.entries.len(), o.file.entries.len());
        let mut added = 0;
        for entry in entries {
            added += usize::from(Self::put(o, entry));
        }
        if added > 0 || o.unsaved > 0 {
            if let Err(e) = Self::commit(&path, &self.seen, o) {
                o.entries.truncate(live);
                o.file.entries.truncate(filed);
                return Err(e);
            }
        }
        Ok(added)
    }

    /// Copies of the keys with these addresses, for the backup to lock and upload.
    pub(crate) fn copies(&self, addresses: &[String]) -> Result<Vec<Entry>, String> {
        addresses.iter().map(|a| self.find(a).map(Entry::copy)).collect()
    }

    fn find(&self, address: &str) -> Result<&Entry, String> {
        let o = self.open.as_ref().ok_or("The vault is locked.")?;
        o.entries.iter().find(|s| s.entry.view.address == address).map(|s| &s.entry).ok_or_else(|| "That key is not in the vault.".into())
    }

    /// The secret key as base58 text, the form Phantom and Solflare import.
    pub fn secret_base58(&self, address: &str) -> Result<String, String> {
        Ok(bs58::encode(&self.find(address)?.keypair()[..]).into_string())
    }

    /// Writes the standard Solana keypair file (64 numbers) into `dir`. Never overwrites.
    pub fn export_json(&self, address: &str, dir: &Path) -> Result<PathBuf, String> {
        let kp = self.find(address)?.keypair();
        let mut text = Zeroizing::new(String::with_capacity(260));
        text.push('[');
        for (i, b) in kp.iter().enumerate() {
            if i > 0 {
                text.push(',');
            }
            text.push_str(&b.to_string());
        }
        text.push(']');
        let path = dir.join(format!("{address}.json"));
        let mut f = fs::OpenOptions::new().write(true).create_new(true).open(&path).map_err(|e| match e.kind() {
            std::io::ErrorKind::AlreadyExists => format!("{} already exists.", path.display()),
            _ => format!("Could not write the key file: {e}"),
        })?;
        if let Err(e) = f.write_all(text.as_bytes()).and_then(|()| f.sync_all()) {
            // No half a secret key left lying in the folder.
            drop(f);
            let _ = fs::remove_file(&path);
            return Err(format!("Could not write the key file: {e}"));
        }
        Ok(path)
    }

    /// Deletes these keys and writes the vault file once. Every address must be in the vault, or
    /// nothing is deleted. Returns how many went.
    pub fn delete_many(&mut self, addresses: &[String]) -> Result<usize, String> {
        let path = self.path.clone();
        let o = self.open.as_mut().ok_or("The vault is locked.")?;
        let wanted: HashSet<&str> = addresses.iter().map(String::as_str).collect();
        let gone: HashSet<String> = o.entries.iter().filter(|s| wanted.contains(s.entry.view.address.as_str())).map(|s| s.id.clone()).collect();
        if gone.len() != wanted.len() {
            return Err("That key is not in the vault.".into());
        }
        // Taken out with their places remembered: if the file can't be written, the keys go
        // back where they were. A delete that reported an error must not happen later.
        let mut live_gone = Vec::new();
        for (i, s) in std::mem::take(&mut o.entries).into_iter().enumerate() {
            if gone.contains(&s.id) {
                live_gone.push((i, s));
            } else {
                o.entries.push(s);
            }
        }
        let mut file_gone = Vec::new();
        for (i, fe) in std::mem::take(&mut o.file.entries).into_iter().enumerate() {
            if gone.contains(&fe.id) {
                file_gone.push((i, fe));
            } else {
                o.file.entries.push(fe);
            }
        }
        // A deleted key's "this PC only" mark goes with it.
        let marks_before = o.file.local_only.clone();
        let mut marks = Self::marks(o);
        if !marks.is_empty() {
            let n = marks.len();
            marks.retain(|a| !wanted.contains(a.as_str()));
            if marks.len() != n {
                Self::set_marks(o, &marks);
            }
        }
        if let Err(e) = Self::commit(&path, &self.seen, o) {
            for (i, s) in live_gone {
                o.entries.insert(i, s);
            }
            for (i, fe) in file_gone {
                o.file.entries.insert(i, fe);
            }
            o.file.local_only = marks_before;
            return Err(e);
        }
        Ok(gone.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAST: Kdf = Kdf { m_kib: 64, t: 1, p: 1 };
    const PW: &str = "plum-Trombone-41-glacier-kite";

    /// A scratch folder inside the build output, so tests never touch the real profile or %TEMP%.
    struct Scratch(PathBuf);
    impl Scratch {
        fn new(name: &str) -> Self {
            let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("target").join("test-vaults").join(name);
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn vault(&self) -> Vault {
            Vault::new(self.0.join("vault.json"))
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn entry(seed_byte: u8) -> Entry {
        let seed = Secret::of(&[seed_byte; 32]);
        let public = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        let view = EntryView { address: bs58::encode(public).into_string(), prefix_len: 3, suffix_len: 0, tries: 42, at: 1_700_000_000_000 };
        Entry { view, seed }
    }

    #[test]
    fn a_recovery_key_needs_exactly_32_digits_ignoring_separators() {
        let bytes = [9; RECOVERY_BYTES];
        let code = recovery_text(&bytes);
        assert_eq!(code.len(), 39);
        let spaced = code.to_ascii_lowercase().replace('-', " \n");
        assert_eq!(*recovery_bytes(&spaced).unwrap(), bytes);
        assert!(recovery_bytes(&code[..code.len() - 1]).is_none());
        assert!(recovery_bytes(&format!("{code}A")).is_none());
    }

    #[test]
    fn a_score_three_password_still_opens_an_old_vault_but_cannot_be_set_again() {
        const LEGACY: &str = "TestMeNow!";
        assert_eq!(strength(LEGACY).score, 3);
        let s = Scratch::new("legacy-password");
        let mut v = s.vault();
        assert!(v.create(LEGACY, FAST).is_err());
        let recovery = v.create(PW, FAST).unwrap();
        v.add(entry(1)).unwrap();
        assert!(v.recover(&recovery, LEGACY, FAST).is_err());

        // Model a file saved by 0.4.0 with its old password policy.
        let o = v.open.as_mut().unwrap();
        let kek = derive(&master_key(LEGACY, &o.file.kdf).unwrap()[..], "vanityvault/v1/kek");
        o.file.key_by_password = seal(&kek, &aad(&o.file.vault_id, "key/password"), &o.key[..]);
        Vault::stamp(&v.path, &v.seen, o).unwrap();
        v.lock().unwrap();
        assert_eq!(v.unlock(LEGACY).unwrap(), Opened::Open);
        v.check(LEGACY).unwrap();
        assert_eq!(v.list(), vec![entry(1).view]);
    }

    #[test]
    fn round_trip_and_wrong_password() {
        let s = Scratch::new("round-trip");
        let mut v = s.vault();
        assert_eq!(v.status(), "none");
        v.create(PW, FAST).unwrap();
        assert_eq!(v.status(), "open");
        let e = entry(7);
        let (address, secret) = (e.view.address.clone(), bs58::encode(&e.keypair()[..]).into_string());
        v.add(e).unwrap();
        v.add(entry(9)).unwrap();
        v.lock().unwrap();
        assert_eq!(v.status(), "locked");
        assert!(v.list().is_empty());
        assert!(v.secret_base58(&address).is_err());

        let mut v = s.vault();
        assert_eq!(v.unlock("plum-Trombone-41-glacier-kitf").unwrap_err(), "Wrong password.");
        v.unlock(PW).unwrap();
        assert_eq!(v.list().len(), 2);
        assert_eq!(v.list()[1].address, address);
        assert_eq!(v.secret_base58(&address).unwrap(), secret);
    }

    #[test]
    fn the_file_shows_nothing_readable() {
        let s = Scratch::new("opaque");
        let mut v = s.vault();
        v.create(PW, FAST).unwrap();
        let e = entry(7);
        let address = e.view.address.clone();
        let secret = v.add(e).and_then(|_| v.secret_base58(&address)).unwrap();
        let text = fs::read_to_string(s.0.join("vault.json")).unwrap();
        for needle in [address.as_str(), secret.as_str(), &B64.encode([7u8; 32]), &hex(&[7u8; 32]), PW] {
            assert!(!text.contains(needle), "the vault file leaks {needle}");
        }
    }

    #[test]
    fn recovery_key_sets_a_new_password() {
        let s = Scratch::new("recovery");
        let mut v = s.vault();
        let recovery = v.create(PW, FAST).unwrap();
        assert_eq!(recovery.len(), 39, "{recovery}");
        v.add(entry(7)).unwrap();

        let mut v = s.vault();
        let new_pw = "walrus-Lantern-88-orbit-fig";
        assert!(v.recover("AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA", new_pw, FAST).is_err());
        assert!(v.recover("nonsense", new_pw, FAST).is_err());
        assert!(v.recover(&recovery, "abc", FAST).is_err());
        v.recover(&recovery.to_lowercase().replace('-', " "), new_pw, FAST).unwrap();
        assert_eq!(v.list().len(), 1);

        let mut v = s.vault();
        assert!(v.unlock(PW).is_err());
        v.unlock(new_pw).unwrap();
        assert_eq!(v.list().len(), 1);
    }

    #[test]
    fn tampering_is_caught() {
        let s = Scratch::new("tamper");
        let mut v = s.vault();
        v.create(PW, FAST).unwrap();
        v.add(entry(7)).unwrap();
        v.add(entry(9)).unwrap();
        let path = s.0.join("vault.json");
        let mut file: VaultFile = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        // Swap the two encrypted blobs but keep their ids: each is tied to its own id.
        let (a, b) = (file.entries[0].sealed.clone(), file.entries[1].sealed.clone());
        file.entries[0].sealed = b;
        file.entries[1].sealed = a;
        fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();
        // Neither opens in the other's place.
        let mut v = s.vault();
        assert_eq!(v.unlock(PW).unwrap(), Opened::Damaged);
        assert!(v.list().is_empty());
    }

    #[test]
    fn one_damaged_key_does_not_lock_the_others_in() {
        let s = Scratch::new("damaged");
        let path = s.0.join("vault.json");
        let mut v = s.vault();
        let recovery = v.create(PW, FAST).unwrap();
        for n in [7, 8, 9] {
            v.add(entry(n)).unwrap();
        }
        let mut file: VaultFile = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let ct = &mut file.entries[1].sealed.ct;
        let flipped = if ct.starts_with('A') { "B" } else { "A" };
        ct.replace_range(..1, flipped);
        fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();

        // Both ways in open the other two, and say so until the user has accepted it.
        let mut v = s.vault();
        assert_eq!(v.unlock(PW).unwrap(), Opened::Damaged);
        assert_eq!(v.list().len(), 2);
        v.lock().unwrap();
        assert_eq!(v.recover(&recovery, PW, FAST).unwrap(), Opened::Damaged);
        v.add(entry(10)).unwrap();
        v.accept().unwrap();
        v.lock().unwrap();
        assert_eq!(v.unlock(PW).unwrap(), Opened::Open);
        assert_eq!(v.list().len(), 3);
        // The entry that can't be read is still in the file.
        let file: VaultFile = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!((file.entries.len(), file.damaged.len()), (3, 1));
    }

    #[test]
    fn a_vault_file_put_in_the_way_is_moved_aside_and_not_overwritten() {
        let (s, other) = (Scratch::new("in-the-way"), Scratch::new("in-the-way-other"));
        let mut old = other.vault();
        old.create(PW, FAST).unwrap();
        old.add(entry(50)).unwrap();
        let foreign = fs::read(other.0.join("vault.json")).unwrap();

        let mut v = s.vault();
        v.create(PW, FAST).unwrap();
        v.add(entry(1)).unwrap();
        fs::write(s.0.join("vault.json"), &foreign).unwrap();
        // If staging our next save fails, the other file stays at its original path.
        let tmp = s.0.join("vault.tmp");
        fs::create_dir(&tmp).unwrap();
        assert!(v.add(entry(2)).is_err());
        assert_eq!(fs::read(s.0.join("vault.json")).unwrap(), foreign);
        fs::remove_dir(tmp).unwrap();
        v.add(entry(3)).unwrap();
        v.lock().unwrap();

        let aside: Vec<PathBuf> = fs::read_dir(&s.0).unwrap().map(|e| e.unwrap().path()).filter(|p| p.to_string_lossy().contains("vault.replaced-")).collect();
        assert_eq!(aside.len(), 1);
        assert_eq!(fs::read(&aside[0]).unwrap(), foreign);
        v.unlock(PW).unwrap();
        assert_eq!(v.list().len(), 3);
    }

    #[test]
    fn an_old_file_put_back_under_an_open_vault_does_not_cost_the_newer_keys() {
        let s = Scratch::new("put-back");
        let path = s.0.join("vault.json");
        let mut v = s.vault();
        v.create(PW, FAST).unwrap();
        v.add(entry(1)).unwrap();
        let old = fs::read(&path).unwrap();
        v.add(entry(2)).unwrap();
        // Nothing is waiting to be written when the old copy comes back, or the file goes.
        fs::write(&path, &old).unwrap();
        v.lock().unwrap();
        assert_eq!(v.unlock(PW).unwrap(), Opened::Open);
        assert_eq!(v.list().len(), 2);
        fs::remove_file(&path).unwrap();
        v.lock().unwrap();
        assert_eq!(v.unlock(PW).unwrap(), Opened::Open);
        assert_eq!(v.list().len(), 2);
    }

    #[test]
    fn a_later_save_from_another_pc_is_left_in_place() {
        let s = Scratch::new("later-save");
        let path = s.0.join("vault.json");
        let mut a = s.vault();
        a.create(PW, FAST).unwrap();
        a.add(entry(1)).unwrap();
        // The same vault on another PC, which adds a key. The sync tool brings that file here.
        let mut b = s.vault();
        b.unlock(PW).unwrap();
        b.add(entry(2)).unwrap();
        let theirs = fs::read(&path).unwrap();
        a.lock().unwrap();
        assert_eq!(fs::read(&path).unwrap(), theirs);
        assert_eq!(a.unlock(PW).unwrap(), Opened::Open);
        assert_eq!(a.list().len(), 2);
    }

    #[test]
    fn a_lock_under_a_hunt_builds_on_a_later_save_from_another_pc() {
        let s = Scratch::new("later-save-hunt");
        let path = s.0.join("vault.json");
        let mut a = s.vault();
        a.create(PW, FAST).unwrap();
        a.add(entry(1)).unwrap();
        let mut b = s.vault();
        b.unlock(PW).unwrap();
        b.add(entry(2)).unwrap();
        a.lock_for_hunt().unwrap();
        a.add(entry(3)).unwrap();
        a.end_hunt().unwrap();
        assert_eq!(a.unlock(PW).unwrap(), Opened::Open);
        assert_eq!(a.list().len(), 3);
        assert_eq!(fs::read_dir(&s.0).unwrap().filter(|f| f.as_ref().unwrap().file_name().to_string_lossy().contains("replaced")).count(), 0);

        // A later save with a key cut out of it is not built on: the vault locks, the hunt has
        // nowhere to put its finds, and the file stays as it is.
        b.unlock(PW).unwrap();
        b.add(entry(4)).unwrap();
        edit_file(&s, |f| drop(f["entries"].as_array_mut().unwrap().pop()));
        let cut = fs::read(&path).unwrap();
        a.lock_for_hunt().unwrap_err();
        assert_eq!((a.status(), a.guarding()), ("locked", false));
        assert_eq!(fs::read(&path).unwrap(), cut);
    }

    #[test]
    fn a_higher_save_number_without_our_keys_does_not_win() {
        for hunting in [false, true] {
            let s = Scratch::new(if hunting { "fork-hunt" } else { "fork" });
            let path = s.0.join("vault.json");
            let mut a = s.vault();
            a.create(PW, FAST).unwrap();
            a.add(entry(1)).unwrap();
            let common = fs::read(&path).unwrap();
            // This PC finds a key, while the other one, which has not seen it, saves twice.
            a.add(entry(2)).unwrap();
            fs::write(&path, &common).unwrap();
            let mut b = s.vault();
            b.unlock(PW).unwrap();
            b.add(entry(3)).unwrap();
            b.add(entry(4)).unwrap();
            let theirs = fs::read(&path).unwrap();
            if hunting {
                a.lock_for_hunt().unwrap();
                a.end_hunt().unwrap();
            } else {
                a.lock().unwrap();
            }
            a.unlock(PW).unwrap();
            assert!(a.list().iter().any(|e| e.address == entry(2).view.address));
            // And the other PC's save is still there, whole.
            let kept = fs::read_dir(&s.0).unwrap().map(|f| f.unwrap().path()).find(|p| p.to_string_lossy().contains("replaced"));
            assert_eq!(fs::read(kept.expect("their file is gone")).unwrap(), theirs);
        }
    }

    #[test]
    fn a_new_recovery_key_replaces_the_old_one() {
        let s = Scratch::new("renew");
        let path = s.0.join("vault.json");
        let mut v = s.vault();
        let old = v.create(PW, FAST).unwrap();
        v.add(entry(1)).unwrap();
        assert!(v.renew_recovery("wrong").is_err());
        let new = v.renew_recovery(PW).unwrap();
        assert_ne!(old, new);
        v.lock().unwrap();
        assert!(v.renew_recovery(PW).is_err());
        const NEW: &str = "kite-Glacier-52-trombone-plum";
        assert!(v.recover(&old, NEW, FAST).is_err());
        assert_eq!(v.unlock(PW).unwrap(), Opened::Open);
        v.lock().unwrap();
        assert_eq!(v.recover(&new, NEW, FAST).unwrap(), Opened::Open);
        assert_eq!(v.list().len(), 1);

        // When the file can't be written, the old key goes on working, also after the next save.
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(v.renew_recovery(NEW).is_err());
        fs::remove_dir(&path).unwrap();
        v.lock().unwrap();
        assert_eq!(v.recover(&new, PW, FAST).unwrap(), Opened::Open);
        assert_eq!(v.list().len(), 1);
    }

    #[test]
    fn a_save_from_another_pc_does_not_bring_the_old_recovery_key_back() {
        let s = Scratch::new("renew-fork");
        let path = s.0.join("vault.json");
        let mut a = s.vault();
        let old = a.create(PW, FAST).unwrap();
        let common = fs::read(&path).unwrap();
        let new = a.renew_recovery(PW).unwrap();
        fs::write(&path, &common).unwrap();
        let mut b = s.vault();
        b.unlock(PW).unwrap();
        b.add(entry(1)).unwrap();
        b.add(entry(2)).unwrap();
        a.lock().unwrap();
        assert!(a.recover(&old, PW, FAST).is_err());
        a.recover(&new, PW, FAST).unwrap();
    }

    #[test]
    fn an_old_recovery_key_put_back_into_the_file_is_noticed() {
        let s = Scratch::new("renew-back");
        let path = s.0.join("vault.json");
        let read = || serde_json::from_slice::<serde_json::Value>(&fs::read(&path).unwrap()).unwrap()["key_by_recovery"].clone();
        let mut v = s.vault();
        v.create(PW, FAST).unwrap();
        let before = read();
        v.renew_recovery(PW).unwrap();
        v.lock().unwrap();
        assert_ne!(before, read());
        edit_file(&s, |f| f["key_by_recovery"] = before.clone());
        assert_eq!(v.unlock(PW).unwrap(), Opened::Changed);
        assert!(v.renew_recovery(PW).is_err());
    }

    #[test]
    fn remembering_the_same_account_again_writes_nothing() {
        let s = Scratch::new("same-account");
        let path = s.0.join("vault.json");
        let mut v = s.vault();
        v.create(PW, FAST).unwrap();
        v.set_cloud_account(Some(("ted", "mark"))).unwrap();
        let before = fs::read(&path).unwrap();
        v.set_cloud_account(Some(("ted", "mark"))).unwrap();
        assert_eq!(fs::read(&path).unwrap(), before);
        v.set_cloud_account(None).unwrap();
        assert_eq!(v.cloud_account(), None);
    }

    #[test]
    fn a_file_moved_away_under_a_warning_stays_away() {
        let s = Scratch::new("moved-away");
        let path = s.0.join("vault.json");
        let mut v = s.vault();
        v.create(PW, FAST).unwrap();
        v.add(entry(1)).unwrap();
        v.add(entry(2)).unwrap();
        v.lock().unwrap();
        edit_file(&s, |f| drop(f["entries"].as_array_mut().unwrap().pop()));
        assert_eq!(v.unlock(PW).unwrap(), Opened::Changed);
        fs::remove_file(&path).unwrap();
        v.lock().unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn a_vault_nobody_can_open_is_set_aside_whole() {
        let s = Scratch::new("set-aside");
        let mut v = s.vault();
        v.create(PW, FAST).unwrap();
        v.add(entry(1)).unwrap();
        assert!(v.set_aside().is_err(), "not while it is open");
        v.lock().unwrap();
        let before = fs::read(s.0.join("vault.json")).unwrap();
        let to = v.set_aside().unwrap();
        assert_eq!(v.status(), "none");
        assert_eq!(fs::read(to).unwrap(), before);
        v.create(PW, FAST).unwrap();
        assert!(v.list().is_empty());
    }

    #[test]
    fn an_oversized_password_step_is_rejected_before_allocation() {
        assert_eq!(
            stretch(PW, &[1; 16], Kdf { m_kib: MAX_KDF_MEMORY_KIB + 1, t: 1, p: 1 }).err().as_deref(),
            Some("The password settings are not valid.")
        );
    }

    #[test]
    fn export_writes_a_solana_keypair_file_once() {
        let s = Scratch::new("export");
        let mut v = s.vault();
        v.create(PW, FAST).unwrap();
        let e = entry(7);
        let address = e.view.address.clone();
        v.add(e).unwrap();
        let path = v.export_json(&address, &s.0).unwrap();
        let bytes: Vec<u8> = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(bytes.len(), 64);
        assert_eq!(&bytes[..32], &[7u8; 32]);
        assert_eq!(bs58::encode(&bytes[32..]).into_string(), address);
        assert!(v.export_json(&address, &s.0).unwrap_err().contains("already exists"));
    }

    #[test]
    fn delete_and_weak_passwords() {
        let s = Scratch::new("delete");
        let mut v = s.vault();
        assert!(v.create("password1", FAST).is_err());
        assert_eq!(v.status(), "none");
        v.create(PW, FAST).unwrap();
        assert!(v.create(PW, FAST).is_err());
        let e = entry(7);
        let address = e.view.address.clone();
        v.add(e).unwrap();
        assert_eq!(v.delete_many(std::slice::from_ref(&address)).unwrap(), 1);
        assert!(v.delete_many(std::slice::from_ref(&address)).is_err());
        let mut v = s.vault();
        v.unlock(PW).unwrap();
        assert!(v.list().is_empty());
    }

    #[test]
    fn a_delete_that_cannot_be_written_does_not_happen_later() {
        let s = Scratch::new("delete-rollback");
        let mut v = s.vault();
        v.create(PW, FAST).unwrap();
        for b in 1..=3 {
            v.add(entry(b)).unwrap();
        }
        let before: Vec<String> = v.list().into_iter().map(|e| e.address).collect();
        v.set_local_only(&[before[1].clone()], true).unwrap();
        // A folder where the vault file should be: nothing can be written.
        let file = s.0.join("vault.json");
        let kept = fs::read(&file).unwrap();
        fs::remove_file(&file).unwrap();
        fs::create_dir(&file).unwrap();
        assert!(v.delete_many(&[before[1].clone()]).is_err());
        assert!(!v.unwritten());
        // The key is still there, in its old place, with its mark.
        let now: Vec<String> = v.list().into_iter().map(|e| e.address).collect();
        assert_eq!(now, before);
        assert!(v.local_only().contains(&before[1]));
        // The file can be written again: the next save writes all three keys.
        fs::remove_dir(&file).unwrap();
        fs::write(&file, kept).unwrap();
        v.add(entry(4)).unwrap();
        let mut v = s.vault();
        v.unlock(PW).unwrap();
        assert_eq!(v.list().len(), 4);
        assert!(v.list().iter().any(|e| e.address == before[1]));
    }

    #[test]
    fn this_pc_only_marks_are_locked_and_go_with_a_deleted_key() {
        let s = Scratch::new("local-only");
        let mut v = s.vault();
        v.create(PW, FAST).unwrap();
        v.add(entry(1)).unwrap();
        v.add(entry(2)).unwrap();
        let (a, b) = (entry(1).view.address, entry(2).view.address);
        // A key that is not in the vault gets no mark.
        v.set_local_only(&[a.clone(), b.clone(), "nobody".into()], true).unwrap();
        assert_eq!(v.local_only(), HashSet::from([a.clone(), b.clone()]));
        assert!(!fs::read_to_string(s.0.join("vault.json")).unwrap().contains(&a));
        let mut v = s.vault();
        assert!(v.local_only().is_empty());
        v.unlock(PW).unwrap();
        assert_eq!(v.local_only().len(), 2);
        v.set_local_only(std::slice::from_ref(&a), false).unwrap();
        v.delete_many(std::slice::from_ref(&b)).unwrap();
        let mut v = s.vault();
        v.unlock(PW).unwrap();
        assert!(v.local_only().is_empty());
        // The marks belong to one account's backup: remembering the same account again keeps
        // them, another account or none drops them.
        v.set_cloud_account(Some(("ted.vault.test", "0123abcd"))).unwrap();
        v.set_local_only(std::slice::from_ref(&a), true).unwrap();
        v.set_cloud_account(Some(("ted.vault.test", "0123abcd"))).unwrap();
        assert_eq!(v.local_only().len(), 1);
        v.set_cloud_account(Some(("ted.vault.test", "ffff0000"))).unwrap();
        assert!(v.local_only().is_empty());
        v.set_local_only(std::slice::from_ref(&a), true).unwrap();
        v.set_cloud_account(None).unwrap();
        assert!(v.local_only().is_empty());
    }

    #[test]
    fn the_vault_remembers_its_cloud_account_locked() {
        let s = Scratch::new("cloud-account");
        let mut v = s.vault();
        v.create(PW, FAST).unwrap();
        assert_eq!(v.cloud_account(), None);
        v.set_cloud_account(Some(("ted.vault.test", "0123abcd"))).unwrap();
        // Not readable in the file, and back after a lock and an unlock.
        assert!(!fs::read_to_string(s.0.join("vault.json")).unwrap().contains("ted.vault.test"));
        let mut v = s.vault();
        assert_eq!(v.cloud_account(), None);
        v.unlock(PW).unwrap();
        assert_eq!(v.cloud_account().as_deref(), Some("ted.vault.test"));
        assert_eq!(v.cloud_mark().as_deref(), Some("0123abcd"));
        v.set_cloud_account(None).unwrap();
        let mut v = s.vault();
        v.unlock(PW).unwrap();
        assert_eq!(v.cloud_account(), None);
    }

    #[test]
    fn delete_many_takes_all_or_nothing() {
        let s = Scratch::new("delete-many");
        let mut v = s.vault();
        v.create(PW, FAST).unwrap();
        let es: Vec<Entry> = (1..=3).map(entry).collect();
        let a: Vec<String> = es.iter().map(|e| e.view.address.clone()).collect();
        for e in es {
            v.add(e).unwrap();
        }
        // One address that isn't there: nothing goes.
        assert!(v.delete_many(&[a[0].clone(), "nope".into()]).is_err());
        assert_eq!(v.list().len(), 3);
        assert_eq!(v.delete_many(&[a[0].clone(), a[2].clone()]).unwrap(), 2);
        let mut v = s.vault();
        v.unlock(PW).unwrap();
        let left: Vec<String> = v.list().into_iter().map(|e| e.address).collect();
        assert_eq!(left, vec![a[1].clone()]);
    }

    #[test]
    fn failed_forget_preserves_account_and_exclusions_on_later_save() {
        let s = Scratch::new("failed-forget");
        let mut v = s.vault();
        v.create(PW, FAST).unwrap();
        v.add(entry(1)).unwrap();
        v.set_cloud_account(Some(("tester", "abc"))).unwrap();
        v.set_local_only(&[entry(1).view.address], true).unwrap();
        let tmp = s.0.join("vault.tmp");
        fs::create_dir(&tmp).unwrap();
        assert!(v.forget_cloud_account().is_err());
        fs::remove_dir(&tmp).unwrap();
        v.add(entry(2)).unwrap();
        v.lock().unwrap();
        v.unlock(PW).unwrap();
        assert_eq!(v.cloud_account().as_deref(), Some("tester"));
        assert_eq!(v.local_only(), HashSet::from([entry(1).view.address]));
        v.forget_cloud_account().unwrap();
        v.lock().unwrap();
        v.unlock(PW).unwrap();
        assert!(v.cloud_account().is_none() && v.local_only().is_empty());
    }

    #[test]
    fn failed_writes_do_not_leave_a_new_stamp_or_an_unconfirmed_mark() {
        let s = Scratch::new("failed-stamp");
        let mut v = s.vault();
        v.create(PW, FAST).unwrap();
        v.add(entry(1)).unwrap();
        let snapshot = |v: &Vault| {
            let o = v.open.as_ref().unwrap();
            (o.counter, o.unsaved, serde_json::to_vec(&o.file).unwrap())
        };
        let before = snapshot(&v);
        let tmp = s.0.join("vault.tmp");
        fs::create_dir(&tmp).unwrap();
        assert!(v.renew_recovery(PW).is_err());
        assert_eq!(snapshot(&v), before);
        assert!(v.set_local_only(&[entry(1).view.address], true).is_err());
        assert_eq!(snapshot(&v), before);
        assert!(v.lock_for_hunt().is_err());
        assert_eq!(snapshot(&v), before);
        // An unrelated new find already awaiting a save must stay queued after rollback.
        assert!(v.add(entry(2)).is_err());
        let queued = snapshot(&v);
        assert!(v.delete_many(&[entry(1).view.address]).is_err());
        assert_eq!(snapshot(&v), queued);
        fs::remove_dir(tmp).unwrap();
        v.lock().unwrap();
        assert_eq!(v.unlock(PW).unwrap(), Opened::Open);
        assert_eq!(v.list().len(), 2);
        assert!(v.local_only().is_empty());
    }

    /// A restore that could not be written is not a restore, however often it is tried, and the
    /// one that works counts and writes every key.
    #[test]
    fn a_restore_is_only_done_once_it_is_in_the_file() {
        let s = Scratch::new("failed-restore");
        let mut v = s.vault();
        v.create(PW, FAST).unwrap();
        v.add(entry(1)).unwrap();
        let on_disk = || {
            let mut other = Vault::new(s.0.join("vault.json"));
            other.unlock(PW).unwrap();
            other.list().len()
        };
        let tmp = s.0.join("vault.tmp");
        fs::create_dir(&tmp).unwrap();
        for _ in 0..2 {
            assert!(v.add_many(vec![entry(1), entry(2), entry(3)]).is_err());
            assert_eq!(v.list().len(), 1);
            assert!(!v.unwritten());
        }
        // A find that waits for a write is not taken out with them, and does not count as saved
        // either: restoring that same key fails too, until the file can be written.
        assert!(v.add(entry(4)).is_err());
        assert!(v.add_many(vec![entry(2), entry(4)]).is_err());
        assert!(v.add_many(vec![entry(4)]).is_err());
        assert_eq!(v.list().len(), 2);
        assert!(v.unwritten());
        fs::remove_dir(&tmp).unwrap();
        assert_eq!(on_disk(), 1);
        assert_eq!(v.add_many(vec![entry(4)]).unwrap(), 0);
        assert!(!v.unwritten());
        assert_eq!(on_disk(), 2);
        assert_eq!(v.add_many(vec![entry(1), entry(2), entry(3)]).unwrap(), 2);
        assert_eq!(on_disk(), 4);
        // Nothing new and nothing waiting: nothing is written.
        let bytes = fs::read(s.0.join("vault.json")).unwrap();
        assert_eq!(v.add_many(vec![entry(2)]).unwrap(), 0);
        assert_eq!(fs::read(s.0.join("vault.json")).unwrap(), bytes);
        v.lock().unwrap();
        assert_eq!(v.unlock(PW).unwrap(), Opened::Open);
        assert_eq!(v.list().len(), 4);
    }

    #[test]
    fn a_failed_accept_keeps_the_warning_through_a_later_flush() {
        let s = Scratch::new("failed-accept");
        let mut v = s.vault();
        v.create(PW, FAST).unwrap();
        v.add(entry(1)).unwrap();
        v.lock().unwrap();
        edit_file(&s, |f| f["entries"][0]["ct"] = "".into());
        assert_eq!(v.unlock(PW).unwrap(), Opened::Damaged);
        let tmp = s.0.join("vault.tmp");
        fs::create_dir(&tmp).unwrap();
        assert!(v.add(entry(2)).is_err());
        assert!(v.accept().is_err());
        fs::remove_dir(tmp).unwrap();
        v.lock().unwrap();
        assert_eq!(v.unlock(PW).unwrap(), Opened::Damaged);
        assert_eq!(v.list(), vec![entry(2).view]);
        v.accept().unwrap();
        assert!(!v.unwritten());
        v.lock().unwrap();
        assert_eq!(v.unlock(PW).unwrap(), Opened::Open);
    }

    #[test]
    fn failed_destroy_preserves_the_open_vault_and_unsaved_finds() {
        let s = Scratch::new("failed-destroy");
        let mut v = s.vault();
        v.create(PW, FAST).unwrap();
        let path = s.0.join("vault.json");
        let saved = fs::read(&path).unwrap();
        v.add(entry(1)).unwrap();
        v.add_soon(entry(2)).unwrap();
        fs::write(&path, &saved).unwrap();
        assert!(v.destroy(PW).is_err());
        assert_eq!(fs::read(&path).unwrap(), saved);
        assert_eq!(v.status(), "open");
        assert_eq!(v.list().len(), 2);
        fs::remove_file(&path).unwrap();
        assert!(v.destroy(PW).is_err());
        assert_eq!(v.status(), "open");
        v.lock().unwrap();
        assert_eq!(v.unlock(PW).unwrap(), Opened::Open);
        assert_eq!(v.list().len(), 2);
    }

    #[test]
    fn destroy_needs_the_password_and_removes_the_file() {
        let dir = Scratch::new("destroy");
        let mut v = dir.vault();
        v.create(PW, FAST).unwrap();
        assert!(v.check("not the password").is_err());
        assert!(v.destroy("not the password").is_err());
        assert_eq!(v.status(), "open");
        v.check(PW).unwrap();
        v.destroy(PW).unwrap();
        assert_eq!(v.status(), "none");
        v.create(PW, FAST).unwrap();
    }

    /// How many keys the file on disk holds, read by a second vault object.
    fn on_disk(s: &Scratch) -> usize {
        let mut other = s.vault();
        other.unlock(PW).unwrap();
        other.list().len()
    }

    #[test]
    fn a_burst_of_finds_is_few_writes_and_loses_nothing() {
        let s = Scratch::new("burst");
        let mut v = s.vault();
        v.create(PW, FAST).unwrap();
        // A lone find is written at once.
        v.add_soon(entry(1)).unwrap();
        assert_eq!(on_disk(&s), 1);
        // A burst right after it waits: all in the open vault, none of them in the file yet.
        for i in 2..=200 {
            v.add_soon(entry(i)).unwrap();
        }
        assert_eq!(v.list().len(), 200);
        assert_eq!(on_disk(&s), 1);
        // Too early for the timed save, so still nothing.
        v.save_due().unwrap();
        assert_eq!(on_disk(&s), 1);
        // Once the gap has passed, one save writes them all.
        std::thread::sleep(SAVE_GAP + Duration::from_millis(100));
        v.save_due().unwrap();
        assert_eq!(on_disk(&s), 200);
        // The same key again is not added twice.
        v.add_soon(entry(7)).unwrap();
        assert_eq!(v.list().len(), 200);
        // Waiting keys go out with any other change to the vault...
        v.add_soon(entry(201)).unwrap();
        assert_eq!(on_disk(&s), 200);
        v.add(entry(202)).unwrap();
        assert_eq!(on_disk(&s), 202);
        v.add_soon(entry(203)).unwrap();
        let first = v.list().last().unwrap().address.clone();
        v.delete_many(std::slice::from_ref(&first)).unwrap();
        assert_eq!(on_disk(&s), 202);
        // ...with a flush, and with locking the vault.
        v.add_soon(entry(204)).unwrap();
        v.flush().unwrap();
        assert_eq!(on_disk(&s), 203);
        v.add_soon(entry(205)).unwrap();
        v.lock().unwrap();
        assert_eq!(on_disk(&s), 204);
        // Every key that came back opens to the right address.
        v.unlock(PW).unwrap();
        assert_eq!(v.list().len(), 204);
        assert!(v.add_soon(entry(206)).is_ok());
        v.lock().unwrap();
        assert!(v.add_soon(entry(207)).is_err());
    }

    impl Scratch {
        /// A vault that remembers its save counter in a second folder, as the app does.
        fn remembering(&self) -> Vault {
            self.vault().remembering(self.0.join("roaming").join("seen.json"))
        }
    }

    #[test]
    fn an_older_copy_of_the_file_is_noticed() {
        let s = Scratch::new("older");
        let path = s.0.join("vault.json");
        let mut v = s.remembering();
        v.create(PW, FAST).unwrap();
        v.add(entry(1)).unwrap();
        let old = fs::read(&path).unwrap();
        v.add(entry(2)).unwrap();
        v.lock().unwrap();
        assert_eq!(s.remembering().unlock(PW).unwrap(), Opened::Open);

        // The old file comes back: it is a valid vault, so only this PC's memory can tell.
        fs::write(&path, &old).unwrap();
        assert_eq!(s.vault().unlock(PW).unwrap(), Opened::Open);
        let mut v = s.remembering();
        assert_eq!(v.unlock(PW).unwrap(), Opened::Older);
        assert_eq!(v.list().len(), 1);
        // Locked again without accepting: the warning stays.
        v.lock().unwrap();
        let mut v = s.remembering();
        assert_eq!(v.unlock(PW).unwrap(), Opened::Older);
        // Accepted: this file is the current one from now on, and newer than every earlier save.
        v.accept().unwrap();
        v.lock().unwrap();
        assert_eq!(s.remembering().unlock(PW).unwrap(), Opened::Open);
        fs::write(&path, &old).unwrap();
        assert_eq!(s.remembering().unlock(PW).unwrap(), Opened::Older);
    }

    #[test]
    fn a_key_cut_out_of_the_file_is_noticed() {
        let s = Scratch::new("cut");
        let path = s.0.join("vault.json");
        let mut v = s.vault();
        v.create(PW, FAST).unwrap();
        v.add(entry(1)).unwrap();
        v.add(entry(2)).unwrap();
        v.lock().unwrap();
        let mut file: VaultFile = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let cut = file.entries.remove(0);
        fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();
        // No memory outside the file is needed for this one.
        let mut v = s.vault();
        assert_eq!(v.unlock(PW).unwrap(), Opened::Changed);
        assert_eq!(v.list().len(), 1);
        v.accept().unwrap();
        v.lock().unwrap();
        assert_eq!(s.vault().unlock(PW).unwrap(), Opened::Open);

        // The same key put in twice, and a state record from another save, show too.
        let mut file: VaultFile = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let state = file.state.clone();
        file.entries.push(cut);
        fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();
        assert_eq!(s.vault().unlock(PW).unwrap(), Opened::Changed);
        file.state = Some(Sealed { nonce: state.as_ref().unwrap().nonce.clone(), ct: file.entries[0].sealed.ct.clone() });
        fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();
        assert_eq!(s.vault().unlock(PW).unwrap(), Opened::Changed);
    }

    #[test]
    fn a_file_from_before_the_state_record_gets_one() {
        let s = Scratch::new("upgrade");
        let path = s.0.join("vault.json");
        let mut v = s.vault();
        v.create(PW, FAST).unwrap();
        v.add(entry(1)).unwrap();
        v.lock().unwrap();
        let strip = || {
            let mut file: VaultFile = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            file.state = None;
            fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();
        };
        // An old file on a PC that has never seen this vault: opens, and gets its record.
        strip();
        assert!(!String::from_utf8(fs::read(&path).unwrap()).unwrap().contains("\"state\""));
        assert_eq!(s.remembering().unlock(PW).unwrap(), Opened::Open);
        assert!(String::from_utf8(fs::read(&path).unwrap()).unwrap().contains("\"state\""));
        // The record taken out again, on a PC that has seen the vault with one: a warning.
        strip();
        assert_eq!(s.remembering().unlock(PW).unwrap(), Opened::Changed);
    }

    #[test]
    fn the_recovery_key_keeps_the_warning_and_destroy_forgets_the_vault() {
        let s = Scratch::new("recover-older");
        let path = s.0.join("vault.json");
        let mut v = s.remembering();
        let recovery = v.create(PW, FAST).unwrap();
        let old = fs::read(&path).unwrap();
        v.add(entry(1)).unwrap();
        v.lock().unwrap();
        fs::write(&path, &old).unwrap();
        const NEW: &str = "walrus-Pencil-88-harbor-moss";
        let mut v = s.remembering();
        assert_eq!(v.recover(&recovery, NEW, FAST).unwrap(), Opened::Older);
        v.lock().unwrap();
        let mut v = s.remembering();
        assert_eq!(v.unlock(NEW).unwrap(), Opened::Older);
        v.accept().unwrap();

        let seen = s.0.join("roaming").join("seen.json");
        assert_ne!(fs::read(&seen).unwrap(), b"{}");
        v.destroy(NEW).unwrap();
        assert_eq!(fs::read(&seen).unwrap(), b"{}");
        assert_eq!(s.remembering().create(PW, FAST).map(|_| ()), Ok(()));
    }

    #[test]
    fn a_swapped_file_does_not_get_another_password_accepted() {
        const OTHER: &str = "walrus-Pencil-88-harbor-moss";
        let (s, t) = (Scratch::new("swap-mine"), Scratch::new("swap-theirs"));
        let mut v = s.vault();
        v.create(PW, FAST).unwrap();
        v.add(entry(1)).unwrap();
        let mut theirs = t.vault();
        theirs.create(OTHER, FAST).unwrap();
        theirs.lock().unwrap();
        // Someone swaps the file on disk for a vault of their own while this one is open.
        fs::copy(t.0.join("vault.json"), s.0.join("vault.json")).unwrap();
        assert!(v.check(OTHER).is_err());
        v.check(PW).unwrap();
        // Locked, the file is all there is to go by.
        v.open = None;
        v.check(OTHER).unwrap();
    }

    #[test]
    fn a_hunt_under_a_locked_vault_keeps_its_finds() {
        let s = Scratch::new("locked-hunt");
        let mut v = s.vault();
        v.create(PW, FAST).unwrap();
        let before = entry(7);
        let (old_address, old_secret) = (before.view.address.clone(), bs58::encode(&before.keypair()[..]).into_string());
        v.add(before).unwrap();

        v.lock_for_hunt().unwrap();
        assert_eq!(v.status(), "locked");
        assert!(v.guarding());
        // Locked means locked: nothing from before the lock can be read or listed.
        assert!(v.list().is_empty());
        assert!(v.secret_base58(&old_address).is_err());
        assert!(v.copies(std::slice::from_ref(&old_address)).is_err());
        assert!(v.delete_many(std::slice::from_ref(&old_address)).is_err());

        let (a, b) = (entry(9), entry(11));
        let (address_a, secret_a) = (a.view.address.clone(), bs58::encode(&a.keypair()[..]).into_string());
        let address_b = b.view.address.clone();
        v.add(a).unwrap();
        v.add_soon(b).unwrap();
        v.end_hunt().unwrap();
        assert!(!v.guarding());
        // With the hunt over, a find has nowhere to go.
        assert!(v.add(entry(13)).is_err());

        // The waiting finds are as unreadable in the file as everything else.
        let text = fs::read_to_string(s.0.join("vault.json")).unwrap();
        for needle in [address_a.as_str(), secret_a.as_str(), &B64.encode([9u8; 32]), &hex(&[9u8; 32])] {
            assert!(!text.contains(needle), "the vault file leaks {needle}");
        }

        let mut v = s.vault();
        assert_eq!(v.unlock(PW).unwrap(), Opened::Open);
        let listed: Vec<String> = v.list().into_iter().map(|e| e.address).collect();
        assert_eq!(listed.len(), 3);
        assert!(listed.contains(&address_a) && listed.contains(&address_b));
        assert_eq!(v.secret_base58(&address_a).unwrap(), secret_a);
        assert_eq!(v.secret_base58(&old_address).unwrap(), old_secret);
        v.lock().unwrap();

        // They moved into the vault proper: nothing waits in the file any more.
        assert!(!fs::read_to_string(s.0.join("vault.json")).unwrap().contains("waiting"));
        let mut v = s.vault();
        assert_eq!(v.unlock(PW).unwrap(), Opened::Open);
        assert_eq!(v.list().len(), 3);
    }

    #[test]
    fn unlocking_in_the_middle_of_a_locked_hunt() {
        let s = Scratch::new("locked-hunt-unlock");
        let mut v = s.vault();
        v.create(PW, FAST).unwrap();
        v.lock_for_hunt().unwrap();
        v.add_soon(entry(7)).unwrap();
        v.add_soon(entry(9)).unwrap();

        // A wrong password leaves the hunt as it was: it can still put a find away.
        assert_eq!(v.unlock("plum-Trombone-41-glacier-kitf").unwrap_err(), "Wrong password.");
        assert!(v.guarding());
        v.add_soon(entry(11)).unwrap();

        assert_eq!(v.unlock(PW).unwrap(), Opened::Open);
        assert!(!v.guarding());
        assert_eq!(v.list().len(), 3);
        // The hunt is still running: its next find goes straight into the open vault.
        v.add(entry(13)).unwrap();
        assert_eq!(v.list().len(), 4);

        // A second stretch gets a key of its own.
        v.lock_for_hunt().unwrap();
        v.add(entry(15)).unwrap();
        v.end_hunt().unwrap();
        let mut v = s.vault();
        assert_eq!(v.unlock(PW).unwrap(), Opened::Open);
        assert_eq!(v.list().len(), 5);
    }

    /// Reads the vault file as plain JSON, lets `change` edit it, and writes it back.
    fn edit_file(s: &Scratch, change: impl FnOnce(&mut serde_json::Value)) {
        let path = s.0.join("vault.json");
        let mut json: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        change(&mut json);
        fs::write(&path, serde_json::to_vec_pretty(&json).unwrap()).unwrap();
    }

    fn with_waiting(name: &str) -> Scratch {
        let s = Scratch::new(name);
        let mut v = s.vault();
        v.create(PW, FAST).unwrap();
        v.add(entry(7)).unwrap();
        v.lock_for_hunt().unwrap();
        v.add(entry(9)).unwrap();
        v.add(entry(11)).unwrap();
        v.add(entry(13)).unwrap();
        v.end_hunt().unwrap();
        s
    }

    #[test]
    fn a_waiting_find_cut_off_the_end_is_noticed() {
        let s = with_waiting("locked-hunt-cut");
        edit_file(&s, |f| {
            f["waiting"][0]["finds"].as_array_mut().unwrap().pop();
        });
        let mut v = s.vault();
        assert_eq!(v.unlock(PW).unwrap(), Opened::Changed);
        // The two that are left are real and are in the open vault, but nothing is written
        // until the user accepts.
        assert_eq!(v.list().len(), 3);
        v.lock().unwrap();
        let mut v = s.vault();
        assert_eq!(v.unlock(PW).unwrap(), Opened::Changed);
        v.accept().unwrap();
        v.lock().unwrap();
        let mut v = s.vault();
        assert_eq!(v.unlock(PW).unwrap(), Opened::Open);
        assert_eq!(v.list().len(), 3);
    }

    #[test]
    fn a_waiting_find_that_was_moved_or_made_up_is_refused() {
        // Two finds swapped: each is locked to its place in the list, so neither opens.
        let s = with_waiting("locked-hunt-swap");
        edit_file(&s, |f| f["waiting"][0]["finds"].as_array_mut().unwrap().swap(0, 1));
        let mut v = s.vault();
        assert_eq!(v.unlock(PW).unwrap(), Opened::Changed);
        assert_eq!(v.list().len(), 2);

        // A find copied from another stretch of the same vault: locked with another key.
        let s = with_waiting("locked-hunt-foreign");
        let mut v = s.vault();
        v.unlock(PW).unwrap();
        v.lock_for_hunt().unwrap();
        v.add(entry(15)).unwrap();
        v.end_hunt().unwrap();
        let donor = with_waiting("locked-hunt-donor");
        let stolen = serde_json::from_slice::<serde_json::Value>(&fs::read(donor.0.join("vault.json")).unwrap()).unwrap()["waiting"][0]["finds"][0].clone();
        edit_file(&s, |f| f["waiting"][0]["finds"].as_array_mut().unwrap().push(stolen));
        let mut v = s.vault();
        assert_eq!(v.unlock(PW).unwrap(), Opened::Changed);
        assert_eq!(v.list().len(), 5);

        // A whole record nobody with the vault key made.
        let s = with_waiting("locked-hunt-bogus");
        edit_file(&s, |f| {
            let mut fake = f["waiting"][0].clone();
            fake["id"] = serde_json::Value::String("0011223344556677".into());
            f["waiting"].as_array_mut().unwrap().push(fake);
        });
        let mut v = s.vault();
        assert_eq!(v.unlock(PW).unwrap(), Opened::Changed);
        assert_eq!(v.list().len(), 4);
    }

    #[test]
    fn the_recovery_key_also_brings_in_the_waiting_finds() {
        let s = Scratch::new("locked-hunt-recover");
        let mut v = s.vault();
        let recovery = v.create(PW, FAST).unwrap();
        v.lock_for_hunt().unwrap();
        v.add(entry(7)).unwrap();
        v.end_hunt().unwrap();
        let mut v = s.vault();
        assert_eq!(v.recover(&recovery, "kite-Glacier-52-trombone-plum", FAST).unwrap(), Opened::Open);
        assert_eq!(v.list().len(), 1);
    }

    #[test]
    fn the_waiting_list_is_part_of_the_tamper_check() {
        // The whole list deleted by hand: the state record still names the stretch.
        let s = with_waiting("locked-hunt-wiped");
        edit_file(&s, |f| {
            f.as_object_mut().unwrap().remove("waiting");
        });
        let mut v = s.vault();
        assert_eq!(v.unlock(PW).unwrap(), Opened::Changed);
        assert_eq!(v.list().len(), 1);
    }

    #[test]
    fn an_old_waiting_record_put_back_does_not_bring_a_deleted_key_back() {
        let s = with_waiting("locked-hunt-replay");
        let old = serde_json::from_slice::<serde_json::Value>(&fs::read(s.0.join("vault.json")).unwrap()).unwrap()["waiting"].clone();
        let mut v = s.vault();
        assert_eq!(v.unlock(PW).unwrap(), Opened::Open);
        let gone = entry(9).view.address;
        v.delete_many(std::slice::from_ref(&gone)).unwrap();
        v.lock().unwrap();
        edit_file(&s, |f| f["waiting"] = old);
        let mut v = s.vault();
        assert_eq!(v.unlock(PW).unwrap(), Opened::Changed);
        assert!(!v.list().iter().any(|e| e.address == gone), "a deleted key came back from an old record");
        assert_eq!(v.list().len(), 3);
    }

    #[test]
    fn a_locked_hunt_never_writes_over_a_file_it_did_not_write() {
        let s = Scratch::new("locked-hunt-restored");
        let mut v = s.vault();
        v.create(PW, FAST).unwrap();
        v.add(entry(7)).unwrap();
        let path = s.0.join("vault.json");
        let backup = fs::read(&path).unwrap();
        v.add(entry(9)).unwrap();
        v.lock_for_hunt().unwrap();
        v.add(entry(11)).unwrap();

        // The user puts an earlier copy of the vault file back while the hunt runs.
        fs::write(&path, &backup).unwrap();
        let err = v.add(entry(13)).unwrap_err();
        assert!(err.contains("was changed while the vault was locked"), "{err}");
        assert_eq!(fs::read(&path).unwrap(), backup, "the hunt wrote over the file that was put back");
        // The hunt ends, and still has nowhere to write: it keeps its finds for the unlock.
        assert!(v.end_hunt().is_err());
        assert!(v.guarding());
        assert_eq!(fs::read(&path).unwrap(), backup);

        // Unlocking opens the file that is there now, and both of the hunt's finds join it from memory.
        v.unlock(PW).unwrap();
        let listed: Vec<String> = v.list().into_iter().map(|e| e.address).collect();
        assert!(listed.contains(&entry(7).view.address));
        assert!(listed.contains(&entry(11).view.address) && listed.contains(&entry(13).view.address));
        assert!(!listed.contains(&entry(9).view.address), "the key that the earlier copy never had");
        assert!(!v.guarding());
    }

    #[test]
    fn an_unanswered_warning_survives_saves_and_locks() {
        let s = Scratch::new("pending-warning");
        let mut v = s.remembering();
        v.create(PW, FAST).unwrap();
        v.add(entry(7)).unwrap();
        let path = s.0.join("vault.json");
        let older = fs::read(&path).unwrap();
        v.add(entry(9)).unwrap();
        v.lock().unwrap();
        fs::write(&path, &older).unwrap();

        let mut v = s.remembering();
        assert_eq!(v.unlock(PW).unwrap(), Opened::Older);
        // A hunt that is running puts a find away while the warning is up.
        v.add_soon(entry(11)).unwrap();
        v.flush().unwrap();
        // Locking under a hunt is refused in this state, and the vault is locked all the same.
        assert!(v.lock_for_hunt().is_err());
        assert_eq!(v.status(), "locked");
        assert!(!v.guarding());

        // The warning is still there: neither the save nor the lock made the file "current".
        let mut v = s.remembering();
        assert_ne!(v.unlock(PW).unwrap(), Opened::Open);
        assert_eq!(v.list().len(), 2);
        v.lock().unwrap();
        let mut v = s.remembering();
        assert_ne!(v.unlock(PW).unwrap(), Opened::Open);
        v.accept().unwrap();
        v.lock().unwrap();
        let mut v = s.remembering();
        assert_eq!(v.unlock(PW).unwrap(), Opened::Open);
        assert_eq!(v.list().len(), 2);
    }

    #[test]
    fn a_vault_file_that_asks_for_absurd_password_settings_is_refused() {
        let s = Scratch::new("kdf-bounds");
        let mut v = s.vault();
        v.create(PW, FAST).unwrap();
        v.lock().unwrap();
        edit_file(&s, |f| f["kdf"]["m_kib"] = serde_json::json!(4_000_000_000u32));
        assert_eq!(s.vault().unlock(PW).unwrap_err(), "The vault file is damaged.");
    }

    #[test]
    fn finds_held_in_memory_survive_a_warning_that_is_declined() {
        let s = Scratch::new("locked-hunt-declined");
        let mut v = s.remembering();
        v.create(PW, FAST).unwrap();
        v.add(entry(7)).unwrap();
        let path = s.0.join("vault.json");
        let older = fs::read(&path).unwrap();
        v.add(entry(9)).unwrap();
        v.lock_for_hunt().unwrap();
        v.add(entry(11)).unwrap();
        // An earlier copy of the file is put back, and the hunt finds one more key.
        fs::write(&path, &older).unwrap();
        assert!(v.add(entry(13)).is_err());

        // Unlocking warns about the older file. The user answers "lock it again".
        assert_ne!(v.unlock(PW).unwrap(), Opened::Open);
        assert_eq!(v.list().len(), 3);
        v.lock().unwrap();

        // The hunt's two finds were only in memory: locking wrote them, and the warning is still there.
        let mut v = s.remembering();
        assert_ne!(v.unlock(PW).unwrap(), Opened::Open);
        let listed: Vec<String> = v.list().into_iter().map(|e| e.address).collect();
        assert!(listed.contains(&entry(11).view.address) && listed.contains(&entry(13).view.address), "the hunt's finds were lost");
    }

    #[test]
    fn an_old_password_put_back_is_noticed() {
        let s = Scratch::new("old-wrap");
        let mut v = s.vault();
        let recovery = v.create(PW, FAST).unwrap();
        v.add(entry(7)).unwrap();
        v.lock().unwrap();
        let old: serde_json::Value = serde_json::from_slice(&fs::read(s.0.join("vault.json")).unwrap()).unwrap();

        // The password is changed with the recovery key, because the old one got out.
        let mut v = s.vault();
        assert_eq!(v.recover(&recovery, "kite-Glacier-52-trombone-plum", FAST).unwrap(), Opened::Open);
        v.lock().unwrap();
        let mut v = s.vault();
        assert_eq!(v.unlock("kite-Glacier-52-trombone-plum").unwrap(), Opened::Open, "a changed password alone is no warning");
        v.lock().unwrap();

        // Someone puts the old password's way in back into the file.
        edit_file(&s, |f| {
            f["kdf"] = old["kdf"].clone();
            f["key_by_password"] = old["key_by_password"].clone();
        });
        let mut v = s.vault();
        assert_eq!(v.unlock(PW).unwrap(), Opened::Changed);
    }

    #[test]
    fn waiting_finds_are_kept_when_the_state_record_is_gone() {
        let s = with_waiting("locked-hunt-no-state");
        edit_file(&s, |f| {
            f.as_object_mut().unwrap().remove("state");
        });
        let mut v = s.vault();
        // No record says which finds to expect, so the ones the vault key opens are taken.
        v.unlock(PW).unwrap();
        assert_eq!(v.list().len(), 4);
        v.accept().unwrap();
        v.lock().unwrap();
        let mut v = s.vault();
        assert_eq!(v.unlock(PW).unwrap(), Opened::Open);
        assert_eq!(v.list().len(), 4);
    }

    #[test]
    fn a_key_that_could_not_be_written_is_kept_and_written_later() {
        let s = Scratch::new("write-fails");
        let mut v = s.vault();
        v.create(PW, FAST).unwrap();
        v.add(entry(7)).unwrap();
        let path = s.0.join("vault.json");
        let good = fs::read(&path).unwrap();

        // The vault file can't be replaced: a folder sits where it should go.
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(v.add(entry(9)).is_err());
        assert_eq!(v.list().len(), 2, "the key is in the open vault all the same");

        // Locking would throw that key away, so the vault stays open and says why.
        let err = v.lock().unwrap_err();
        assert!(err.contains("still open"), "{err}");
        assert_eq!(v.status(), "open");
        // The same under a hunt.
        assert!(v.lock_for_hunt().is_err());
        assert_eq!(v.status(), "open");
        assert!(!v.guarding());

        // The disk works again: the next lock writes the key.
        fs::remove_dir(&path).unwrap();
        fs::write(&path, &good).unwrap();
        v.lock().unwrap();
        assert_eq!(v.status(), "locked");
        let mut v = s.vault();
        assert_eq!(v.unlock(PW).unwrap(), Opened::Open);
        assert_eq!(v.list().len(), 2);
    }

    #[test]
    fn opening_an_open_vault_again_keeps_its_unwritten_keys() {
        let s = Scratch::new("reopen-open");
        let mut v = s.vault();
        v.create(PW, FAST).unwrap();
        v.add(entry(7)).unwrap();
        // A hunt list find that is still waiting for the next write.
        v.add_soon(entry(9)).unwrap();
        v.add_soon(entry(11)).unwrap();
        assert_eq!(v.unlock(PW).unwrap(), Opened::Open);
        assert_eq!(v.list().len(), 3);
    }

    #[test]
    fn a_file_with_waiting_finds_is_one_an_older_version_refuses() {
        let s = Scratch::new("format-waiting");
        let path = s.0.join("vault.json");
        let format = || serde_json::from_slice::<serde_json::Value>(&fs::read(&path).unwrap()).unwrap()["format"].as_u64().unwrap();
        let mut v = s.vault();
        v.create(PW, FAST).unwrap();
        assert_eq!(format(), 1);
        v.lock_for_hunt().unwrap();
        v.add(entry(7)).unwrap();
        v.end_hunt().unwrap();
        // 0.3.6 and older open format 1 only, so they leave this file alone.
        assert_eq!(format(), 2);
        let mut v = s.vault();
        assert_eq!(v.unlock(PW).unwrap(), Opened::Open);
        v.lock().unwrap();
        assert_eq!(format(), 1);
    }

    #[test]
    fn waiting_finds_without_a_state_record_are_a_changed_file() {
        // Also on a PC that has never seen this vault: a file with waiting finds always has a record.
        let s = with_waiting("locked-hunt-stateless");
        edit_file(&s, |f| {
            f.as_object_mut().unwrap().remove("state");
        });
        assert_eq!(s.vault().unlock(PW).unwrap(), Opened::Changed);
    }
}
