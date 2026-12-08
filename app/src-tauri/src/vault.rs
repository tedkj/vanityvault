//! The local vault: one encrypted file that holds every key the app finds.
//!
//! Scheme (the online backup in `backup.rs` uses the same building blocks):
//! - password -> Argon2id -> master key -> HKDF-SHA256 -> `kek`;
//! - a random 32-byte vault key, stored twice: wrapped with `kek`, and wrapped with a key derived
//!   from the printed recovery key;
//! - each entry is XChaCha20-Poly1305 under the vault key with a random 24-byte nonce.
//! The AAD ties every blob to this vault and to its role, so blobs can't be swapped around.
//! Nothing in the file is readable without the password or the recovery key, addresses included.
//!
//! Every entry is tamper-proof on its own; the `state` record makes the file tamper-evident as a
//! whole. It holds a save counter and a fingerprint of the list of keys, locked with the vault
//! key, so a key that was cut out shows. The last counter is also remembered outside the file
//! (`remembering`), so an older copy of the whole file shows too. Both are warnings, not refusals:
//! putting a backup back is a fair thing to do, and whoever can swap the file can also wipe that
//! memory. See `Opened`.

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
/// Hunt list finds that come within this long of the last save wait for the next one, so a
/// burst of hundreds of finds is one write of the file and not hundreds (see `add_soon`).
const SAVE_GAP: Duration = Duration::from_secs(1);
const MIN_SCORE: u8 = 3;
pub(crate) const RECOVERY_BYTES: usize = 20;
const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub(crate) type Secret = Zeroizing<[u8; 32]>;

/// Argon2id cost. The default takes about a second on a normal PC.
#[derive(Clone, Copy)]
pub struct Kdf {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}
pub const DEFAULT_KDF: Kdf = Kdf { m_kib: 262_144, t: 3, p: 1 };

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
    /// The save counter and the fingerprint of the key list (`State`), locked with the vault key.
    /// Files from before version 0.3.2 have none and get one the first time they are opened.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    state: Option<Sealed>,
}

#[derive(Serialize, Deserialize)]
struct State {
    /// Goes up by one with every save of the file.
    n: u64,
    /// SHA-256 over the sorted ids of every entry in the file.
    ids: String,
}

/// What opening the vault found. The vault is open in all three cases; the last two are for the
/// user to look at and then `accept` or lock again.
#[derive(Serialize, Clone, Copy, PartialEq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Opened {
    Open,
    /// The file is a complete, valid vault, but an older save than this PC last saw.
    Older,
    /// The list of keys is not the one the app last saved, or the state record is gone or unreadable.
    Changed,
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
    let _ = fs::write(at, serde_json::to_vec(&map).expect("a map of numbers always serializes"));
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
}

pub struct Vault {
    path: PathBuf,
    /// Where this PC remembers each vault's last save counter, if anywhere.
    seen: Option<PathBuf>,
    open: Option<Open>,
}

#[derive(Serialize)]
pub struct Strength {
    score: u8,
    pub(crate) ok: bool,
    hint: String,
}

pub fn strength(password: &str) -> Strength {
    if password.is_empty() {
        return Strength { score: 0, ok: false, hint: String::new() };
    }
    let e = zxcvbn::zxcvbn(password, &[]);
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

/// The slow password step (Argon2id): turns a password and a salt into a master key.
pub(crate) fn stretch(password: &str, salt: &[u8], kdf: Kdf) -> Result<Secret, String> {
    let params = Params::new(kdf.m_kib, kdf.t, kdf.p, Some(32)).map_err(|_| "The password settings are not valid.")?;
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), salt, &mut out[..])
        .map_err(|_| "This PC could not run the password step (not enough free memory?).")?;
    Ok(out)
}

pub(crate) fn derive(ikm: &[u8], info: &str) -> Secret {
    let mut out = Zeroizing::new([0u8; 32]);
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
    let mut out = Zeroizing::new([0u8; 32]);
    if bytes.len() != 32 {
        return None;
    }
    out.copy_from_slice(bytes);
    Some(out)
}

pub(crate) fn recovery_text(bytes: &[u8; RECOVERY_BYTES]) -> String {
    // 20 bytes = 160 bits = 32 base32 characters, shown as 8 groups of 4.
    let (mut out, mut acc, mut bits) = (String::new(), 0u32, 0u32);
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
    (n == RECOVERY_BYTES).then_some(out)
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
        let mut out = Zeroizing::new(self.seed.to_vec());
        out.extend_from_slice(&serde_json::to_vec(&self.view).expect("plain data always serializes"));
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
        Self { path, seen: None, open: None }
    }

    /// Keeps each vault's last save counter in the file `seen`, which should live in another
    /// folder than the vault file, so an old vault file that comes back is noticed.
    pub fn remembering(mut self, seen: PathBuf) -> Self {
        self.seen = Some(seen);
        self
    }

    /// Compares the file with its own state record and with this PC's memory. Returns what was
    /// found and the highest save counter known.
    fn assess(&self, file: &VaultFile, key: &[u8; 32]) -> (Opened, u64) {
        let seen = seen(&self.seen, &file.vault_id);
        let top = seen.unwrap_or(0);
        let Some(sealed) = &file.state else {
            // No record: a file from before 0.3.2, unless this PC has seen this vault with one.
            return (if seen.is_some() { Opened::Changed } else { Opened::Open }, top);
        };
        let state = unseal(key, &aad(&file.vault_id, "state"), sealed).and_then(|p| serde_json::from_slice::<State>(&p).ok());
        match state {
            None => (Opened::Changed, top),
            Some(s) if s.ids != fingerprint(file) => (Opened::Changed, top.max(s.n)),
            Some(s) if s.n < top => (Opened::Older, top),
            Some(s) => (Opened::Open, s.n),
        }
    }

    /// Writes the file with a fresh state record: the next save counter and the fingerprint of the
    /// keys in it now. This PC remembers the counter.
    fn stamp(path: &Path, seen: &Option<PathBuf>, o: &mut Open) -> Result<(), String> {
        o.counter += 1;
        let state = State { n: o.counter, ids: fingerprint(&o.file) };
        let plain = serde_json::to_vec(&state).expect("plain data always serializes");
        o.file.state = Some(seal(&o.key, &aad(&o.file.vault_id, "state"), &plain));
        Self::write(path, &o.file)?;
        remember(seen, &o.file.vault_id, Some(o.counter));
        Ok(())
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
        Self::stamp(&self.path, &self.seen, o)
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

    fn read(&self) -> Result<VaultFile, String> {
        let text = fs::read(&self.path).map_err(|e| format!("Could not read the vault file: {e}"))?;
        let file: VaultFile = serde_json::from_slice(&text).map_err(|_| "The vault file is damaged.")?;
        if file.format != FORMAT || file.kdf.alg != "argon2id" {
            return Err("This vault file was made by a newer version of VanityVault.".into());
        }
        Ok(file)
    }

    /// Writes to a temporary file first and then swaps it in, so a crash can't leave half a vault.
    fn write(path: &Path, file: &VaultFile) -> Result<(), String> {
        let err = |e: std::io::Error| format!("Could not save the vault file: {e}");
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir).map_err(err)?;
        }
        let tmp = path.with_extension("tmp");
        let mut f = fs::File::create(&tmp).map_err(err)?;
        f.write_all(&serde_json::to_vec_pretty(file).expect("the vault file always serializes")).map_err(err)?;
        f.sync_all().map_err(err)?;
        drop(f);
        fs::rename(&tmp, path).map_err(err)
    }

    fn load_entries(file: &VaultFile, key: &[u8; 32]) -> Result<Vec<Stored>, String> {
        file.entries
            .iter()
            .map(|fe| {
                unseal(key, &aad(&file.vault_id, &format!("entry/{}", fe.id)), &fe.sealed)
                    .and_then(|p| Entry::from_plain(&p))
                    .map(|entry| Stored { id: fe.id.clone(), entry })
                    .ok_or_else(|| "The vault file is damaged: one of its keys can't be read.".to_string())
            })
            .collect()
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
        let key: Secret = Zeroizing::new(random::<32>());
        let recovery = Zeroizing::new(random::<RECOVERY_BYTES>());
        let file = VaultFile {
            format: FORMAT,
            key_by_password: seal(&kek, &aad(&vault_id, "key/password"), &key[..]),
            key_by_recovery: seal(&derive(&recovery[..], "vanityvault/v1/recovery"), &aad(&vault_id, "key/recovery"), &key[..]),
            vault_id,
            kdf,
            entries: Vec::new(),
            cloud: None,
            state: None,
        };
        let mut o = Open { file, key, entries: Vec::new(), unsaved: 0, saved_at: None, counter: 0 };
        Self::stamp(&self.path, &self.seen, &mut o)?;
        self.open = Some(o);
        Ok(recovery_text(&recovery))
    }

    pub fn unlock(&mut self, password: &str) -> Result<Opened, String> {
        let file = self.read()?;
        let kek = derive(&master_key(password, &file.kdf)?[..], "vanityvault/v1/kek");
        let key = unseal(&kek, &aad(&file.vault_id, "key/password"), &file.key_by_password)
            .and_then(|k| to_secret(&k))
            .ok_or("Wrong password.")?;
        let entries = Self::load_entries(&file, &key)?;
        let (opened, counter) = self.assess(&file, &key);
        self.open = Some(Open { file, key, entries, unsaved: 0, saved_at: None, counter });
        if opened == Opened::Open {
            self.settle();
        }
        Ok(opened)
    }

    /// Opens the vault with the recovery key and sets a new password. The recovery key stays valid.
    pub fn recover(&mut self, recovery_key: &str, new_password: &str, kdf: Kdf) -> Result<Opened, String> {
        let mut file = self.read()?;
        let recovery = recovery_bytes(recovery_key).ok_or("That is not a valid recovery key. It has 32 letters and digits.")?;
        let key = unseal(&derive(&recovery[..], "vanityvault/v1/recovery"), &aad(&file.vault_id, "key/recovery"), &file.key_by_recovery)
            .and_then(|k| to_secret(&k))
            .ok_or("That recovery key does not open this vault.")?;
        if !strength(new_password).ok {
            return Err("That password is too easy to guess. Use a longer phrase.".into());
        }
        let entries = Self::load_entries(&file, &key)?;
        // The new password goes into the file as it is: its state record stays for `accept`.
        let (opened, counter) = self.assess(&file, &key);
        file.kdf = KdfFile { alg: "argon2id".into(), m_kib: kdf.m_kib, t: kdf.t, p: kdf.p, salt: B64.encode(random::<16>()) };
        let kek = derive(&master_key(new_password, &file.kdf)?[..], "vanityvault/v1/kek");
        file.key_by_password = seal(&kek, &aad(&file.vault_id, "key/password"), &key[..]);
        Self::write(&self.path, &file)?;
        self.open = Some(Open { file, key, entries, unsaved: 0, saved_at: None, counter });
        if opened == Opened::Open {
            self.settle();
        }
        Ok(opened)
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
            let file = self.read()?;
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
        let vault_id = self.read()?.vault_id;
        self.open = None;
        fs::remove_file(&self.path).map_err(|e| format!("Could not delete the vault file: {e}"))?;
        remember(&self.seen, &vault_id, None);
        Ok(())
    }

    /// Writes the open vault to its file. Every waiting key goes with it.
    fn save(path: &Path, seen: &Option<PathBuf>, o: &mut Open) -> Result<(), String> {
        Self::stamp(path, seen, o)?;
        o.unsaved = 0;
        o.saved_at = Some(Instant::now());
        Ok(())
    }

    /// Forgets the vault key and every decrypted secret, after writing any keys still waiting.
    pub fn lock(&mut self) {
        let _ = self.flush();
        self.open = None;
    }

    /// The VanityCloud username this vault remembers, if any (and if the vault is open).
    pub fn cloud_account(&self) -> Option<String> {
        let o = self.open.as_ref()?;
        let plain = unseal(&o.key, &aad(&o.file.vault_id, "cloud"), o.file.cloud.as_ref()?)?;
        String::from_utf8(plain.to_vec()).ok()
    }

    /// Remembers this vault's VanityCloud username, or forgets it with None. Writes the file.
    pub fn set_cloud_account(&mut self, username: Option<&str>) -> Result<(), String> {
        let path = self.path.clone();
        let o = self.open.as_mut().ok_or("The vault is locked.")?;
        o.file.cloud = username.map(|u| seal(&o.key, &aad(&o.file.vault_id, "cloud"), u.as_bytes()));
        Self::save(&path, &self.seen, o)
    }

    pub fn list(&self) -> Vec<EntryView> {
        self.open.iter().flat_map(|o| o.entries.iter().rev().map(|s| s.entry.view.clone())).collect()
    }

    pub fn add(&mut self, entry: Entry) -> Result<(), String> {
        let path = self.path.clone();
        let o = self.open.as_mut().ok_or("The vault is locked.")?;
        if o.entries.iter().any(|s| s.entry.view.address == entry.view.address) {
            return Ok(());
        }
        let id = hex(&random::<8>());
        let sealed = seal(&o.key, &aad(&o.file.vault_id, &format!("entry/{id}")), &entry.plain());
        o.file.entries.push(FileEntry { id: id.clone(), sealed });
        o.entries.push(Stored { id, entry });
        Self::save(&path, &self.seen, o)
    }

    /// Like `add`, for hunt list finds, which can come hundreds at a time. The key is in the open
    /// vault at once. The file is written at once too, unless it was written less than
    /// `SAVE_GAP` ago: then the key waits, in memory only, for `save_due`, `flush` or any other
    /// change to the vault. A crash in that time loses the waiting keys, which nobody has used yet.
    pub fn add_soon(&mut self, entry: Entry) -> Result<(), String> {
        let path = self.path.clone();
        let o = self.open.as_mut().ok_or("The vault is locked.")?;
        if o.entries.iter().any(|s| s.entry.view.address == entry.view.address) {
            return Ok(());
        }
        let id = hex(&random::<8>());
        let sealed = seal(&o.key, &aad(&o.file.vault_id, &format!("entry/{id}")), &entry.plain());
        o.file.entries.push(FileEntry { id: id.clone(), sealed });
        o.entries.push(Stored { id, entry });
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
            _ => Ok(()),
        }
    }

    /// Writes the waiting keys now, if there are any.
    pub fn flush(&mut self) -> Result<(), String> {
        match &mut self.open {
            Some(o) if o.unsaved > 0 => Self::save(&self.path, &self.seen, o),
            _ => Ok(()),
        }
    }

    /// Adds several keys with one write of the file. Keys already in the vault are passed over.
    /// Returns how many were new.
    pub fn add_many(&mut self, entries: Vec<Entry>) -> Result<usize, String> {
        let path = self.path.clone();
        let o = self.open.as_mut().ok_or("The vault is locked.")?;
        let mut added = 0;
        for entry in entries {
            if o.entries.iter().any(|s| s.entry.view.address == entry.view.address) {
                continue;
            }
            let id = hex(&random::<8>());
            let sealed = seal(&o.key, &aad(&o.file.vault_id, &format!("entry/{id}")), &entry.plain());
            o.file.entries.push(FileEntry { id: id.clone(), sealed });
            o.entries.push(Stored { id, entry });
            added += 1;
        }
        if added > 0 {
            Self::save(&path, &self.seen, o)?;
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
        f.write_all(text.as_bytes()).map_err(|e| format!("Could not write the key file: {e}"))?;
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
        o.entries.retain(|s| !gone.contains(&s.id));
        o.file.entries.retain(|fe| !gone.contains(&fe.id));
        Self::save(&path, &self.seen, o)?;
        Ok(gone.len())
    }
}
