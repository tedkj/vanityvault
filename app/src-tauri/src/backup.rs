//! The optional online backup.
//!
//! Everything is locked on this PC before it is sent, so the server stores boxes it cannot open:
//! - password -> Argon2id (salt kept by the server) -> master key -> HKDF-SHA256 -> two keys:
//!   `auth`, which is sent to prove who is signing in and decrypts nothing, and `kek`, which
//!   never leaves this PC;
//! - a random 32-byte vault key per account, stored on the server wrapped with `kek`, and a
//!   second time wrapped with a key made from the printed recovery key;
//! - each key is XChaCha20-Poly1305 under the vault key. The AAD names the account and the entry,
//!   so the server can't move a box to another entry or another account unnoticed;
//! - an entry's id is derived from the vault key and the address, so backing a key up twice
//!   overwrites the same box, and the id tells the server nothing.
//!
//! The server is not trusted: every box it returns is opened, checked against its id, and the
//! secret is checked against its address before it is shown or restored. Password settings from
//! the server are refused when they are weaker than `MIN_KDF`.
//!
//! This is the only part of the app that uses the network, and only after the user says OK (the
//! two requests that carry nothing but the session pass, listing and signing out, don't ask, and
//! the user can tick "stop showing these" until the vault locks): every
//! request is shown in full in the app first (`Asking`), and nothing is sent until it is approved.

use std::collections::{HashMap, HashSet};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde::Serialize;
use serde_json::{json, Value};
use tauri::{AppHandle, Emitter, State};
use zeroize::Zeroizing;

use crate::engine::SharedVault;
use crate::vault::{self, derive, hex, random, seal, unseal, Entry, EntryView, Kdf, Sealed, Secret};
use crate::Held;

/// Where the backup lives.
const API: &str = "https://api.vanityvault.no";
const USER_AGENT: &str = concat!("VanityVault/", env!("CARGO_PKG_VERSION"));
const PER_CALL: usize = 200;
const MAX_PAGES: usize = 40;
const BAD_ANSWER: &str = "The VanityCloud server sent an answer this app could not read.";

/// The weakest password settings the app accepts from a server. Every account so far was made
/// with these (they are today's `DEFAULT_KDF`), so a server that answers with less is making the
/// password cheaper to guess, and is refused. Written out and not tied to `DEFAULT_KDF` on
/// purpose: if the default is ever raised, this floor stays where the oldest accounts are, or
/// they could no longer sign in.
#[cfg(not(test))]
const MIN_KDF: Kdf = Kdf { m_kib: 262_144, t: 3, p: 1 };
#[cfg(test)]
const MIN_KDF: Kdf = Kdf { m_kib: 8, t: 1, p: 1 };

#[derive(Debug)]
pub struct WireError {
    /// The server's answer, or 0 when there was none this app could read.
    pub status: u16,
    pub message: String,
    /// The request certainly never left this PC: it was not approved, or nothing could connect.
    pub unsent: bool,
}

impl WireError {
    fn unsent(message: impl Into<String>) -> Self {
        Self { status: 0, message: message.into(), unsent: true }
    }

    /// The request may have reached the server and done its work there, although no answer says
    /// so. A server that said no (400 to 499) has not stored anything.
    pub fn unclear(&self) -> bool {
        !self.unsent && (self.status == 0 || self.status >= 500)
    }
}

/// How a request reaches the server, so the transport can be swapped out.
pub trait Wire: Send {
    fn call(&self, path: &str, token: Option<&str>, body: Value) -> Result<Value, WireError> {
        self.call_after(path, token, body, &|| Ok(()))
    }
    /// Run the local step after consent and before sending this specific batch.
    /// A refused request never touches the vault. A failed local step sends nothing.
    fn call_after(&self, path: &str, token: Option<&str>, body: Value, before: &dyn Fn() -> Result<(), String>) -> Result<Value, WireError>;
    /// The calls that follow are batch `part` of `parts` of one big job (0 of 0: not a batch).
    fn batch(&self, _part: usize, _parts: usize) {}
}

pub struct Http {
    base: String,
    agent: ureq::Agent,
}

impl Http {
    /// In a debug build, `VANITYVAULT_API` can point the app at another server, for development:
    /// an https address, or plain http on this PC only. A release build always talks to `API`:
    /// nothing in a user's environment can send the backup somewhere else.
    pub fn from_env() -> Self {
        #[cfg(debug_assertions)]
        {
            let local = |u: &str| u.starts_with("http://127.0.0.1:") || u.starts_with("http://localhost:");
            if let Some(base) = std::env::var("VANITYVAULT_API").ok().filter(|u| u.starts_with("https://") || local(u)) {
                return Self::new(&base);
            }
        }
        Self::new(API)
    }

    pub fn new(base: &str) -> Self {
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(30))
            .redirects(0)
            .user_agent(USER_AGENT)
            .build();
        Self { base: base.trim_end_matches('/').to_string(), agent }
    }

    /// Sends `raw`, a JSON text, exactly as it is.
    fn send(&self, path: &str, token: Option<&str>, raw: &str) -> Result<Value, WireError> {
        let mut req = self.agent.post(&format!("{}/v1/{path}", self.base)).set("Content-Type", "application/json");
        if let Some(t) = token {
            req = req.set("Authorization", &format!("Bearer {t}"));
        }
        // An answer is read up to a fixed size: a full account's list is well under a megabyte,
        // and a server gone wrong must not be able to fill the PC's memory.
        fn read(resp: ureq::Response) -> Option<Value> {
            use std::io::Read;
            let mut body = Vec::new();
            resp.into_reader().take(16 * 1024 * 1024 + 1).read_to_end(&mut body).ok()?;
            (body.len() <= 16 * 1024 * 1024).then(|| serde_json::from_slice(&body).ok()).flatten()
        }
        match req.send_string(raw) {
            Ok(resp) => read(resp).ok_or_else(|| WireError { status: 0, message: BAD_ANSWER.into(), unsent: false }),
            Err(ureq::Error::Status(status, resp)) => {
                let said = read(resp).and_then(|v| v["error"].as_str().map(|s| s.chars().take(200).collect::<String>()));
                let message = said.unwrap_or_else(|| format!("The VanityCloud server answered with error {status}."));
                Err(WireError { status, message, unsent: false })
            }
            // No address or no connection: nothing has been sent. Anything later may have been.
            Err(ureq::Error::Transport(e)) if matches!(e.kind(), ureq::ErrorKind::Dns | ureq::ErrorKind::ConnectionFailed) => {
                Err(WireError::unsent("Could not reach the VanityCloud server. Check your internet connection."))
            }
            Err(_) => Err(WireError { status: 0, message: "No answer came back from the VanityCloud server. Check your internet connection.".into(), unsent: false }),
        }
    }
}

impl Wire for Http {
    fn call_after(&self, path: &str, token: Option<&str>, body: Value, before: &dyn Fn() -> Result<(), String>) -> Result<Value, WireError> {
        before().map_err(WireError::unsent)?;
        self.send(path, token, &body.to_string())
    }
}

const CANCELLED: &str = "Cancelled. Nothing was sent.";
const NEW_PASSWORD_IN_DOUBT: &str = "The new password may be set all the same: try it first when you sign in.";

/// The request and its approval belong to one unlock. Closing the vault retires
/// the request even when its answer is already on the way to the waiting thread.
#[derive(Default)]
pub struct Ask {
    prompts: Mutex<Prompts>,
}
pub type SharedAsk = Arc<Ask>;

#[derive(Default)]
struct Prompts {
    next: u64,
    open: bool,
    closing: usize,
    trusted: bool,
    // The sender is taken by the first answer. The slot stays until the receiver
    // consumes it, or a lock cancels it.
    pending: HashMap<u64, Option<mpsc::Sender<(bool, bool)>>>,
}

/// An unlock can finish before the previous backup operation returns from HTTP.
/// Keep requests paused until that operation has yielded and its session is forgotten.
#[must_use = "keep the guard until the backup session has been forgotten"]
pub(crate) struct Closing<'a>(&'a Ask);

impl Drop for Closing<'_> {
    fn drop(&mut self) {
        self.0.prompts.held().closing -= 1;
    }
}

impl Ask {
    pub(crate) fn close(&self) -> Closing<'_> {
        let mut state = self.prompts.held();
        state.open = false;
        state.trusted = false;
        state.pending.clear(); // dropping the senders wakes any waiting calls
        state.closing += 1;
        Closing(self)
    }

    pub fn reopen(&self) {
        self.prompts.held().open = true;
    }

    pub(crate) fn is_open(&self) -> bool {
        let state = self.prompts.held();
        state.open && state.closing == 0
    }

    fn answer(&self, id: u64, ok: bool, trust: bool) {
        if let Some(tx) = self.prompts.held().pending.get_mut(&id).and_then(Option::take) {
            let _ = tx.send((ok, trust));
        }
    }

    fn approve(&self, path: &str, timeout: Duration, show: impl FnOnce(u64) -> bool, dismiss: impl FnOnce(u64)) -> bool {
        let (id, rx) = {
            let mut state = self.prompts.held();
            if !state.open || state.closing != 0 {
                return false;
            }
            if path == "entries/list" || path == "logout" || (path != "speed" && state.trusted) {
                return true;
            }
            let id = state.next;
            state.next += 1;
            let (tx, rx) = mpsc::channel();
            state.pending.insert(id, Some(tx));
            (id, rx)
        };
        // Never hold the prompt lock while emitting an event or waiting for the user.
        let answer = if show(id) { rx.recv_timeout(timeout).ok() } else { None };
        let accepted = {
            let mut state = self.prompts.held();
            let live = state.pending.remove(&id).is_some() && state.open;
            if let (true, Some((true, trust))) = (live, answer) {
                state.trusted |= trust && path != "speed";
                true
            } else {
                false
            }
        };
        if answer.is_none() {
            dismiss(id);
        }
        accepted
    }
}

/// A wire that asks first, for full transparency. Each request is turned into its JSON text once;
/// that text goes to the window as a `net-ask` event and waits for `net_answer`. Only OK sends it,
/// and what is sent is that same text, byte for byte. No answer within ten minutes counts as Cancel.
pub struct Asking {
    inner: Http,
    ask: SharedAsk,
    app: AppHandle,
    /// Which batch of a big job is being asked about, shown as "batch 3 of 7".
    batch: Mutex<(usize, usize)>,
}

impl Asking {
    pub fn new(inner: Http, ask: SharedAsk, app: AppHandle) -> Self {
        Self { inner, ask, app, batch: Mutex::new((0, 0)) }
    }

    fn approved(&self, path: &str, token: Option<&str>, raw: &str) -> bool {
        let (part, parts) = *self.batch.held();
        self.ask.approve(
            path,
            Duration::from_secs(600),
            |id| {
                let shown = json!({
                    "part": part,
                    "parts": parts,
                    "id": id,
                    "path": path,
                    "url": format!("{}/v1/{path}", self.inner.base),
                    "userAgent": USER_AGENT,
                    "signedIn": token.is_some(),
                    "raw": raw,
                });
                self.app.emit("net-ask", shown).is_ok()
            },
            |id| { let _ = self.app.emit("net-dismiss", id); },
        )
    }
}

impl Wire for Asking {
    fn call_after(&self, path: &str, token: Option<&str>, body: Value, before: &dyn Fn() -> Result<(), String>) -> Result<Value, WireError> {
        let raw = body.to_string();
        if !self.approved(path, token, &raw) {
            return Err(WireError::unsent(CANCELLED));
        }
        before().map_err(WireError::unsent)?;
        if !self.ask.is_open() {
            return Err(WireError::unsent(CANCELLED));
        }
        self.inner.send(path, token, &raw)
    }

    fn batch(&self, part: usize, parts: usize) {
        *self.batch.held() = (part, parts);
    }
}

/// The answer to a `net-ask`. `trust`: don't ask again until the vault locks.
#[tauri::command]
pub fn net_answer(ask: State<SharedAsk>, id: u64, ok: bool, trust: bool) {
    ask.answer(id, ok, trust);
}

struct Session {
    username: String,
    account_id: String,
    token: Zeroizing<String>,
    key: Secret,
    /// The backup's keys as last listed, opened and checked.
    remote: Vec<Entry>,
}

/// A new account as this PC made it, before the server has confirmed it.
struct Fresh {
    username: String,
    password: Zeroizing<String>,
    account_id: String,
    key: Secret,
    recovery: Zeroizing<[u8; vault::RECOVERY_BYTES]>,
    auth: Secret,
    body: Value,
}

pub struct Backup {
    wire: Box<dyn Wire>,
    session: Option<Session>,
    /// Accounts sent to the server without a clear answer. Each may exist, and only this PC knows
    /// its recovery key, so it is kept until the account is entered (`register`, `login`), the
    /// server has clearly said no, or the vault locks.
    unconfirmed: Vec<Fresh>,
    /// The account whose recovery key was being replaced when the server's answer got lost: until
    /// another try works, the old key may be dead, and every failure says so.
    doubt: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Listing {
    entries: Vec<EntryView>,
    /// Boxes the server returned that this account's key does not open, or that failed a check.
    unreadable: usize,
}

fn aad(account_id: &str, role: &str) -> String {
    format!("vanityvault-backup/v1/{account_id}/{role}")
}

fn entry_id(key: &Secret, address: &str) -> String {
    hex(&derive(&key[..], &format!("vanityvault-backup/v1/entry-id/{address}"))[..8])
}

/// (`auth`, `kek`) from a password.
fn password_keys(password: &str, salt: &[u8], kdf: Kdf) -> Result<(Secret, Secret), String> {
    let master = vault::stretch(password, salt, kdf)?;
    Ok((derive(&master[..], "vanityvault-backup/v1/auth"), derive(&master[..], "vanityvault-backup/v1/kek")))
}

/// The same pair from the recovery key, which is random and long, so it needs no slow step.
fn recovery_keys(recovery: &[u8]) -> (Secret, Secret) {
    (derive(recovery, "vanityvault-backup/v1/recovery-auth"), derive(recovery, "vanityvault-backup/v1/recovery-kek"))
}

fn kdf_json(k: Kdf) -> Value {
    json!({ "m_kib": k.m_kib, "t": k.t, "p": k.p })
}

fn sealed_json(s: &Sealed) -> Value {
    json!({ "nonce": s.nonce, "ct": s.ct })
}

fn sealed_from(v: &Value) -> Option<Sealed> {
    Some(Sealed { nonce: v["nonce"].as_str()?.to_string(), ct: v["ct"].as_str()?.to_string() })
}

fn clean_username(username: &str) -> Result<String, String> {
    let u = username.trim().to_ascii_lowercase();
    // A made-up name, never an email address: the backup has no business knowing who anyone is.
    if u.contains('@') {
        return Err("Make up a username instead of using your email address. We don't want to know it.".into());
    }
    let ok = (6..=32).contains(&u.len())
        && u.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(&c))
        && u.as_bytes()[0].is_ascii_alphanumeric();
    ok.then_some(u).ok_or_else(|| "Usernames have 6 to 32 letters, digits, dots, dashes or underscores.".into())
}

/// The username is public, so a password made from it is an easy guess.
fn strong(password: &str, username: &str) -> Result<(), String> {
    vault::strength_beside(password, &[username]).ok.then_some(()).ok_or_else(|| "That password is too easy to guess. Use a longer phrase.".into())
}

impl Backup {
    pub fn new(wire: Box<dyn Wire>) -> Self {
        Self { wire, session: None, unconfirmed: Vec::new(), doubt: None }
    }

    /// A card's measured speed, when the user chose to share it (see engine.rs). No account is
    /// involved. It travels the same wire as everything else, so the Send window shows it first.
    /// The whole error comes back, since a lost answer is not the same as a no.
    pub fn share(&self, body: Value) -> Result<(), WireError> {
        self.wire.call("speed", None, body).map(|_| ())
    }

    pub fn username(&self) -> Option<&str> {
        self.session.as_ref().map(|s| s.username.as_str())
    }

    /// Forgets the session and every opened key, without telling the server.
    pub fn forget(&mut self) {
        self.session = None;
        self.unconfirmed.clear();
    }

    /// A mark of the signed-in account's key: the same for every sign-in to one account, whatever
    /// its password, and different for any other account. It says nothing about the key itself.
    pub fn mark(&self) -> Option<String> {
        self.session.as_ref().map(|s| hex(&derive(&s.key[..], "vanityvault-backup/v1/mark")[..16]))
    }

    fn open_call(&self, path: &str, body: Value) -> Result<Value, String> {
        self.wire.call(path, None, body).map_err(|e| e.message)
    }

    /// What the user reads after a call that changes the account: if its answer got lost, the
    /// change may be made all the same, and `then` says what that means for them.
    fn told(e: WireError, then: &str) -> String {
        if e.unclear() { format!("{} {then}", e.message) } else { e.message }
    }

    /// A call as the signed-in user. If the server no longer knows the session, the app signs out.
    fn call(&mut self, path: &str, body: Value) -> Result<Value, String> {
        self.call_after(path, body, &|| Ok(()))
    }

    fn call_after(&mut self, path: &str, body: Value, before: &dyn Fn() -> Result<(), String>) -> Result<Value, String> {
        self.signed_call(path, body, before).map_err(|e| e.message)
    }

    /// The same, with the whole error, for a caller that must know whether the server may have acted.
    fn signed_call(&mut self, path: &str, body: Value, before: &dyn Fn() -> Result<(), String>) -> Result<Value, WireError> {
        let s = self.session.as_ref().ok_or_else(|| WireError::unsent("Sign in to your backup first."))?;
        let r = self.wire.call_after(path, Some(&s.token), body, before);
        if matches!(&r, Err(e) if e.status == 401) {
            self.session = None;
        }
        r
    }

    /// Sends one call per batch, telling the wire which batch each is, so the Send window can say
    /// "batch 3 of 7". Stops at the first that fails; the batches before it are stored.
    fn batched(&mut self, count: usize, mut send: impl FnMut(&mut Self, std::ops::Range<usize>) -> Result<(), String>) -> Result<usize, String> {
        let parts = count.div_ceil(PER_CALL);
        let result = (0..count).step_by(PER_CALL).enumerate().try_for_each(|(i, start)| {
            if parts > 1 {
                self.wire.batch(i + 1, parts);
            }
            send(self, start..(start + PER_CALL).min(count)).map_err(|e| {
                if start > 0 && e == CANCELLED {
                    format!("Cancelled. The first {start} keys were processed. This batch was not sent.")
                } else {
                    e
                }
            })
        });
        self.wire.batch(0, 0);
        result.map(|()| count)
    }

    fn start(&mut self, username: String, account_id: String, key: Secret, answer: &Value) -> Result<(), String> {
        let token = Zeroizing::new(answer["token"].as_str().ok_or(BAD_ANSWER)?.to_string());
        // In an account now, so nothing is left open. (`login` has read what it needs by here.)
        self.unconfirmed.clear();
        self.session = Some(Session { username, account_id, token, key, remote: Vec::new() });
        Ok(())
    }

    /// The salt and password settings for a username. The server answers for unknown names too.
    fn prelogin(&self, username: &str) -> Result<(Vec<u8>, Kdf), String> {
        let r = self.open_call("prelogin", json!({ "username": username }))?;
        let salt = r["salt"].as_str().and_then(|s| B64.decode(s).ok()).filter(|s| s.len() == 16).ok_or(BAD_ANSWER)?;
        let num = |name: &str| r["kdf"][name].as_u64().and_then(|n| u32::try_from(n).ok());
        let kdf = Kdf { m_kib: num("m_kib").ok_or(BAD_ANSWER)?, t: num("t").ok_or(BAD_ANSWER)?, p: num("p").ok_or(BAD_ANSWER)? };
        let fine = (MIN_KDF.m_kib..=vault::MAX_KDF_MEMORY_KIB).contains(&kdf.m_kib) && (MIN_KDF.t..=10).contains(&kdf.t) && (MIN_KDF.p..=4).contains(&kdf.p);
        fine.then_some((salt, kdf)).ok_or_else(|| "The VanityCloud server asked for password settings this app does not accept.".into())
    }

    /// Makes an account and returns its recovery key, which is shown once and never stored.
    pub fn register(&mut self, username: &str, password: &str, kdf: Kdf) -> Result<String, String> {
        let username = clean_username(username)?;
        strong(password, &username)?;
        let known = self.unconfirmed.iter().position(|f| f.username == username && *f.password == password);
        let again = known.is_some();
        let at = match known {
            Some(at) => at,
            None => {
                self.unconfirmed.push(Self::fresh(username, password, kdf)?);
                self.unconfirmed.len() - 1
            }
        };
        let fresh = &self.unconfirmed[at];
        let e = match self.wire.call("register", None, fresh.body.clone()) {
            Ok(r) => return self.registered(at, &r),
            Err(e) => e,
        };
        // On the first try, a request that never left this PC ("don't send", or no connection) and
        // a plain no from the server mean there is no account.
        if !again && (e.unsent || (400..500).contains(&e.status)) {
            self.unconfirmed.remove(at);
            return Err(e.message);
        }
        // Anything else leaves it open: no answer, a server error, or "taken" for an account this
        // PC tried to make before. Signing in to it tells. (Not when nothing was sent this time.)
        if !e.unsent {
            let body = json!({ "username": fresh.username, "auth_key": B64.encode(&fresh.auth[..]) });
            match self.wire.call("login", None, body) {
                Ok(r) if r["account_id"] == fresh.account_id.as_str() => return self.registered(at, &r),
                // The name and password open another account: this one was never made.
                Ok(_) => {
                    self.unconfirmed.remove(at);
                    return Err(e.message);
                }
                // The name is taken and this password doesn't open it: somebody else has it.
                Err(l) if e.status == 409 && l.status == 401 => {
                    self.unconfirmed.remove(at);
                    return Err(e.message);
                }
                Err(_) => {}
            }
        }
        Err(format!(
            "{} Your account may have been made all the same. Try again with the same username and password before you lock the vault: if it was, you get in and its recovery key is shown.",
            e.message
        ))
    }

    /// The server has the account: signed in to it. Returns its recovery key, to be shown once.
    fn registered(&mut self, at: usize, answer: &Value) -> Result<String, String> {
        // Kept if the answer turns out to be no good.
        let token = answer["token"].as_str().is_some();
        if !token {
            return Err(BAD_ANSWER.into());
        }
        let f = self.unconfirmed.swap_remove(at);
        self.start(f.username, f.account_id, f.key, answer)?;
        Ok(vault::recovery_text(&f.recovery))
    }

    /// Everything a new account needs, made on this PC.
    fn fresh(username: String, password: &str, kdf: Kdf) -> Result<Fresh, String> {
        let account_id = hex(&random::<16>());
        let salt = random::<16>();
        let (auth, kek) = password_keys(password, &salt, kdf)?;
        let key = Secret::random();
        let recovery = Zeroizing::new(random::<{ vault::RECOVERY_BYTES }>());
        let (recovery_auth, recovery_kek) = recovery_keys(&recovery[..]);
        let body = json!({
            "account_id": account_id,
            "username": username,
            "salt": B64.encode(salt),
            "kdf": kdf_json(kdf),
            "auth_key": B64.encode(&auth[..]),
            "wrapped_key": sealed_json(&seal(&kek, &aad(&account_id, "key/password"), &key[..])),
            "recovery_auth": B64.encode(&recovery_auth[..]),
            "wrapped_key_recovery": sealed_json(&seal(&recovery_kek, &aad(&account_id, "key/recovery"), &key[..])),
        });
        Ok(Fresh { username, password: Zeroizing::new(password.to_string()), account_id, key, recovery, auth, body })
    }

    /// Returns the account's recovery key when it was made on this PC a moment ago and the key has
    /// not been shown, because the answer to `register` was lost.
    pub fn login(&mut self, username: &str, password: &str) -> Result<Option<String>, String> {
        let username = clean_username(username)?;
        let (salt, kdf) = self.prelogin(&username)?;
        let (auth, kek) = password_keys(password, &salt, kdf)?;
        let r = self.open_call("login", json!({ "username": username, "auth_key": B64.encode(&auth[..]) }))?;
        let account_id = r["account_id"].as_str().ok_or(BAD_ANSWER)?.to_string();
        let key = sealed_from(&r["wrapped_key"])
            .and_then(|w| unseal(&kek, &aad(&account_id, "key/password"), &w))
            .and_then(|k| vault::to_secret(&k))
            .ok_or("The VanityCloud server sent a key that this password does not open.")?;
        let unshown = self.unconfirmed.iter().find(|f| f.account_id == account_id).map(|f| vault::recovery_text(&f.recovery));
        self.start(username, account_id, key, &r)?;
        Ok(unshown)
    }

    /// Signs in with the recovery key and sets a new password. The recovery key stays valid.
    pub fn recover(&mut self, username: &str, recovery_key: &str, new_password: &str, kdf: Kdf) -> Result<(), String> {
        let username = clean_username(username)?;
        let recovery = vault::recovery_bytes(recovery_key).ok_or("That is not a valid recovery key. It has 32 letters and digits.")?;
        strong(new_password, &username)?;
        let (recovery_auth, recovery_kek) = recovery_keys(&recovery[..]);
        let proof = B64.encode(&recovery_auth[..]);
        let r = self.open_call("recover/start", json!({ "username": username, "recovery_auth": proof }))?;
        let account_id = r["account_id"].as_str().ok_or(BAD_ANSWER)?.to_string();
        let key = sealed_from(&r["wrapped_key_recovery"])
            .and_then(|w| unseal(&recovery_kek, &aad(&account_id, "key/recovery"), &w))
            .and_then(|k| vault::to_secret(&k))
            .ok_or("The VanityCloud server sent a key that this recovery key does not open.")?;
        let salt = random::<16>();
        let (auth, kek) = password_keys(new_password, &salt, kdf)?;
        let body = json!({
            "username": username,
            "recovery_auth": proof,
            "salt": B64.encode(salt),
            "kdf": kdf_json(kdf),
            "auth_key": B64.encode(&auth[..]),
            "wrapped_key": sealed_json(&seal(&kek, &aad(&account_id, "key/password"), &key[..])),
        });
        let r = self.wire.call("recover/finish", None, body).map_err(|e| Self::told(e, NEW_PASSWORD_IN_DOUBT))?;
        self.start(username, account_id, key, &r)
    }

    pub fn logout(&mut self) {
        let _ = self.call("logout", json!({}));
        self.session = None;
    }

    /// The sign-in proof for the current password, to confirm a change that can't be undone.
    fn prove(&self, password: &str) -> Result<String, String> {
        let username = self.username().ok_or("Sign in to your backup first.")?.to_string();
        let (salt, kdf) = self.prelogin(&username)?;
        Ok(B64.encode(&password_keys(password, &salt, kdf)?.0[..]))
    }

    pub fn change_password(&mut self, current: &str, new_password: &str, kdf: Kdf) -> Result<(), String> {
        strong(new_password, self.username().unwrap_or_default())?;
        let proof = self.prove(current)?;
        let s = self.session.as_ref().ok_or("Sign in to your backup first.")?;
        let salt = random::<16>();
        let (auth, kek) = password_keys(new_password, &salt, kdf)?;
        let body = json!({
            "auth_key": proof,
            "salt": B64.encode(salt),
            "kdf": kdf_json(kdf),
            "new_auth_key": B64.encode(&auth[..]),
            "wrapped_key": sealed_json(&seal(&kek, &aad(&s.account_id, "key/password"), &s.key[..])),
        });
        let r = self.signed_call("password", body, &|| Ok(())).map_err(|e| Self::told(e, NEW_PASSWORD_IN_DOUBT))?;
        let token = Zeroizing::new(r["token"].as_str().ok_or(BAD_ANSWER)?.to_string());
        if let Some(s) = self.session.as_mut() {
            s.token = token;
        }
        Ok(())
    }

    /// Makes a new recovery key for the account and returns it, to be shown once. The old one stops
    /// working. If the server's answer is lost, neither key can be counted on until another try
    /// works (`doubt`), and every error until then says that.
    pub fn renew_recovery(&mut self, password: &str) -> Result<String, String> {
        let made = self.try_renew(password);
        let account = self.session.as_ref().map(|s| &s.account_id);
        match made {
            Ok(recovery) => {
                self.doubt = None;
                Ok(recovery)
            }
            Err(e) if self.doubt.is_some() && (account.is_none() || account == self.doubt.as_ref()) => {
                Err(format!("{e} Your old recovery key may have stopped working all the same. Make a new one before you count on it."))
            }
            Err(e) => Err(e),
        }
    }

    fn try_renew(&mut self, password: &str) -> Result<String, String> {
        let proof = self.prove(password)?;
        let s = self.session.as_ref().ok_or("Sign in to your backup first.")?;
        let recovery = Zeroizing::new(random::<{ vault::RECOVERY_BYTES }>());
        let (auth, kek) = recovery_keys(&recovery[..]);
        let body = json!({
            "auth_key": proof,
            "recovery_auth": B64.encode(&auth[..]),
            "wrapped_key_recovery": sealed_json(&seal(&kek, &aad(&s.account_id, "key/recovery"), &s.key[..])),
        });
        match self.wire.call("recovery", Some(&s.token), body) {
            Ok(_) => Ok(vault::recovery_text(&recovery)),
            Err(e) => {
                if e.unclear() {
                    self.doubt = Some(s.account_id.clone());
                }
                if e.status == 401 {
                    self.session = None;
                }
                Err(e.message)
            }
        }
    }

    /// Deletes the account and everything in it from the server.
    pub fn delete_account(&mut self, password: &str) -> Result<(), String> {
        let proof = self.prove(password)?;
        self.signed_call("account/delete", json!({ "auth_key": proof }), &|| Ok(()))
            .map_err(|e| Self::told(e, "The account may be deleted all the same: if signing in no longer works, it is."))?;
        self.session = None;
        Ok(())
    }

    /// Fetches every box, opens it and checks it. Boxes that fail are counted, not trusted.
    pub fn list(&mut self) -> Result<Listing, String> {
        let (account_id, key) = self.session.as_ref().map(|s| (s.account_id.clone(), s.key.clone())).ok_or("Sign in to your backup first.")?;
        let (mut found, mut seen, mut unreadable) = (Vec::new(), HashSet::new(), 0);
        let mut after = String::new();
        for page_number in 1..=MAX_PAGES {
            let r = self.call("entries/list", json!({ "after": after }))?;
            let page = r["entries"].as_array().ok_or(BAD_ANSWER)?;
            for e in page {
                let id = e["id"].as_str().ok_or(BAD_ANSWER)?;
                // The pages must move forward, or a server could keep the app asking forever.
                if id <= after.as_str() {
                    return Err(BAD_ANSWER.into());
                }
                after = id.to_string();
                let entry = sealed_from(e)
                    .and_then(|s| unseal(&key, &aad(&account_id, &format!("entry/{id}")), &s))
                    .and_then(|plain| Entry::from_plain(&plain))
                    .filter(|entry| entry.is_consistent() && entry_id(&key, &entry.view.address) == id);
                match entry {
                    Some(entry) if seen.insert(entry.view.address.clone()) => found.push(entry),
                    _ => unreadable += 1,
                }
            }
            if r["more"].as_bool() != Some(true) {
                break;
            }
            if page.is_empty() || page_number == MAX_PAGES {
                return Err(BAD_ANSWER.into());
            }
        }
        found.sort_by_key(|e| std::cmp::Reverse(e.view.at));
        let entries = found.iter().map(|e| e.view.clone()).collect();
        if let Some(s) = self.session.as_mut() {
            s.remote = found;
        }
        Ok(Listing { entries, unreadable })
    }

    /// Locks these keys and stores them. A key that is already there is overwritten in place.
    pub fn upload(&mut self, entries: Vec<Entry>) -> Result<usize, String> {
        self.upload_batches(entries, None)
    }

    /// Keep confirmed batches in the cache even if a later batch is cancelled.
    /// A manual upload also clears the local exclusion for each confirmed batch.
    fn upload_batches(&mut self, entries: Vec<Entry>, manual: Option<&SharedVault>) -> Result<usize, String> {
        let s = self.session.as_ref().ok_or("Sign in to your backup first.")?;
        let (account_id, key) = (s.account_id.clone(), s.key.clone());
        let mut known = self.backed_up()?;
        let count = entries.len();
        let mut remaining = entries.into_iter();
        self.batched(count, |this, range| {
            let chunk: Vec<_> = remaining.by_ref().take(range.len()).collect();
            let boxes: Vec<_> = chunk.iter().map(|e| {
                let id = entry_id(&key, &e.view.address);
                let s = seal(&key, &aad(&account_id, &format!("entry/{id}")), &e.plain());
                json!({ "id": id, "nonce": s.nonce, "ct": s.ct })
            }).collect();
            this.call("entries/put", json!({ "entries": boxes }))?;
            let local = manual.map(|vault| {
                let addresses: Vec<_> = chunk.iter().map(|e| e.view.address.clone()).collect();
                vault.held().set_local_only(&addresses, false)
            });
            if let Some(s) = &mut this.session {
                s.remote.extend(chunk.into_iter().filter(|e| known.insert(e.view.address.clone())));
            }
            if let Some(Err(e)) = local {
                return Err(format!("This batch was backed up, but its automatic backup settings could not be saved. {e}"));
            }
            Ok(())
        })
    }

    /// The addresses in the backup as last listed or uploaded.
    fn backed_up(&self) -> Result<HashSet<String>, String> {
        let s = self.session.as_ref().ok_or("Sign in to your backup first.")?;
        Ok(s.remote.iter().map(|e| e.view.address.clone()).collect())
    }

    /// How many of these keys the backup does not hold, by a listing fetched now.
    pub fn missing(&mut self, addresses: &[String]) -> Result<usize, String> {
        self.list()?;
        let have = self.backed_up()?;
        Ok(addresses.iter().filter(|a| !have.contains(*a)).count())
    }

    /// Copies of keys from the last listing, to put into the local vault.
    pub fn copies(&self, addresses: &[String]) -> Result<Vec<Entry>, String> {
        let s = self.session.as_ref().ok_or("Sign in to your backup first.")?;
        addresses
            .iter()
            .map(|a| s.remote.iter().find(|e| &e.view.address == a).map(Entry::copy).ok_or_else(|| "That key is not in the backup.".to_string()))
            .collect()
    }

    /// Persist exclusions only for a batch the user approved. If the server's reply
    /// gets lost, keep these marks: it may already have removed the keys.
    fn remove(&mut self, addresses: &[String], mark: impl Fn(&[String]) -> Result<(), String>) -> Result<usize, String> {
        let key = self.session.as_ref().map(|s| s.key.clone()).ok_or("Sign in to your backup first.")?;
        self.batched(addresses.len(), |this, range| {
            let chunk = &addresses[range];
            let ids: Vec<_> = chunk.iter().map(|a| entry_id(&key, a)).collect();
            this.call_after("entries/delete", json!({ "ids": ids }), &|| mark(chunk))?;
            if let Some(s) = &mut this.session {
                s.remote.retain(|e| !chunk.contains(&e.view.address));
            }
            Ok(())
        })
    }
}

// --- the commands the UI can call. Each one that can take a while stays off the UI thread.

pub type SharedBackup = Mutex<Backup>;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    signed_in: bool,
    username: String,
    /// The VanityCloud account this vault remembers ('' for none), signed in or not.
    remembered: String,
    /// False for an account remembered before 0.4.0, by name only: its next sign-in takes the
    /// vault password once (`same_account`).
    marked: bool,
}

// Off the UI thread: the backup can be busy for a while (a Send window, a slow network).
#[tauri::command(async)]
pub fn backup_status(backup: State<SharedBackup>, vault: State<SharedVault>) -> Status {
    let (remembered, marked) = {
        let v = vault.held();
        (v.cloud_account().unwrap_or_default(), v.cloud_mark().is_some())
    };
    let b = backup.held();
    Status { signed_in: b.username().is_some(), username: b.username().unwrap_or_default().to_string(), remembered, marked }
}

/// After a sign-in or a new account: the vault remembers whose account it is, by name and by the
/// mark of its key. A failed write doesn't undo the sign-in; the vault just doesn't remember this
/// time.
fn remember(backup: &State<SharedBackup>, vault: &State<SharedVault>) {
    let account = {
        let b = backup.held();
        b.username().map(str::to_string).zip(b.mark())
    };
    if let Some((name, mark)) = account {
        let _ = vault.held().set_cloud_account(Some((&name, &mark)));
    }
}

/// The account just signed in to must be the one the vault remembers, not another one made later
/// under the same name. A name is free again once its account is deleted or has expired, so
/// without this someone at an open vault could make an account of their own under the remembered
/// name, sign in to it without the vault password (`owner`) and back every key up to it.
///
/// The vault password was already checked by `owner` when the name was not the remembered one,
/// so this only has to look at the remembered name. A vault that remembered its account before
/// 0.4.0 knows it by name only: nothing tells its account from a later one, so that one sign-in
/// takes the vault password, and the mark is remembered from then on.
fn same_account(backup: &State<SharedBackup>, vault: &State<SharedVault>, vault_password: &str) -> Result<(), String> {
    let (known, mark) = {
        let v = vault.held();
        (v.cloud_account(), v.cloud_mark())
    };
    let mut b = backup.held();
    let signed_in = b.username().map(str::to_string).zip(b.mark());
    let ask = unproven(signed_in.as_ref().map(|(name, now)| (name.as_str(), now.as_str())), known.as_deref(), mark.as_deref());
    if ask && vault.held().check(vault_password).is_err() {
        b.forget();
        return Err(match mark {
            Some(_) => "That is not the VanityCloud account this vault backs up to: an account with the same name was made later. If the old account is gone, make the vault forget it under Backup first (that takes your vault password).",
            None => "Type your vault password too, this once: this vault remembered its VanityCloud account before the app could tell it from another account of the same name.",
        }
        .into());
    }
    Ok(())
}

/// True when a sign-in under the remembered name has not shown itself to be the remembered
/// account: its key's mark is another one, or the vault has no mark to compare with. A sign-in
/// under any other name is `owner`'s business, and so is none at all.
fn unproven(signed_in: Option<(&str, &str)>, known: Option<&str>, mark: Option<&str>) -> bool {
    match (signed_in, known) {
        (Some((name, now)), Some(known)) if name == known => mark != Some(now),
        _ => false,
    }
}

/// True when `username` is the account the vault already remembers as its own.
fn is_known(known: Option<&str>, username: &str) -> bool {
    known.is_some() && clean_username(username).ok().as_deref() == known
}

/// Which VanityCloud account a vault backs up to is its owner's choice, so it takes the vault
/// password: to make an account, to sign in to another account than the one the vault remembers,
/// and to make the vault forget its account. Without this, someone at an open vault could make an
/// account with a password of their own and upload every key to it. Signing in to the remembered
/// account needs no vault password: that account is the owner's, and its own password guards it.
fn owner(vault: &State<SharedVault>, username: Option<&str>, vault_password: &str) -> Result<(), String> {
    let vault = vault.held();
    if username.is_some_and(|u| is_known(vault.cloud_account().as_deref(), u)) {
        return Ok(());
    }
    vault.check(vault_password)
}

/// One VanityCloud account per vault: a vault that remembers one sends its user back to it
/// (sign in, or the VanityCloud recovery key) instead of into a second account.
#[tauri::command(async)]
pub fn backup_register(
    backup: State<SharedBackup>,
    vault: State<SharedVault>,
    username: String,
    password: String,
    vault_password: String,
) -> Result<String, String> {
    let (password, vault_password) = (Zeroizing::new(password), Zeroizing::new(vault_password));
    let known = vault.held().cloud_account();
    if let Some(known) = known {
        return Err(format!("This vault already has a VanityCloud account: {known}. Sign in to it, or use its VanityCloud recovery key."));
    }
    owner(&vault, None, &vault_password)?;
    let recovery = crate::making_key(|| backup.held().register(&username, &password, vault::DEFAULT_KDF))?;
    remember(&backup, &vault);
    Ok(recovery)
}

#[tauri::command(async)]
pub fn backup_login(
    backup: State<SharedBackup>,
    vault: State<SharedVault>,
    username: String,
    password: String,
    vault_password: String,
) -> Result<Option<String>, String> {
    let (password, vault_password) = (Zeroizing::new(password), Zeroizing::new(vault_password));
    owner(&vault, Some(&username), &vault_password)?;
    let unshown = backup.held().login(&username, &password)?;
    same_account(&backup, &vault, &vault_password)?;
    remember(&backup, &vault);
    Ok(unshown)
}

#[tauri::command(async)]
pub fn backup_recover(
    backup: State<SharedBackup>,
    vault: State<SharedVault>,
    username: String,
    recovery_key: String,
    password: String,
    vault_password: String,
) -> Result<(), String> {
    let (recovery_key, password, vault_password) = (Zeroizing::new(recovery_key), Zeroizing::new(password), Zeroizing::new(vault_password));
    owner(&vault, Some(&username), &vault_password)?;
    backup.held().recover(&username, &recovery_key, &password, vault::DEFAULT_KDF)?;
    same_account(&backup, &vault, &vault_password)?;
    remember(&backup, &vault);
    Ok(())
}

/// Forgets the remembered account on this PC, for when it no longer exists (deleted elsewhere, or
/// unused for 24 months). Nothing is sent.
#[tauri::command(async)]
pub fn backup_forget(vault: State<SharedVault>, vault_password: String) -> Result<(), String> {
    let vault_password = Zeroizing::new(vault_password);
    owner(&vault, None, &vault_password)?;
    vault.held().forget_cloud_account()
}

#[tauri::command(async)]
pub fn backup_logout(backup: State<SharedBackup>) {
    backup.held().logout();
}

#[tauri::command(async)]
pub fn backup_list(backup: State<SharedBackup>) -> Result<Listing, String> {
    backup.held().list()
}

/// Backs up keys from the local vault.
#[tauri::command(async)]
pub fn backup_upload(backup: State<SharedBackup>, vault: State<SharedVault>, addresses: Vec<String>) -> Result<usize, String> {
    let entries = vault.held().copies(&addresses)?;
    backup.held().upload_batches(entries, Some(&vault))
}

/// Backs up the vault's keys that the backup doesn't have yet, for "back up new finds
/// automatically". Returns how many were sent (0 sends nothing and asks nothing).
///
/// Keys the user took out of VanityCloud on purpose (`Vault::local_only`) are left alone: only
/// backing one up by hand sends it again.
#[tauri::command(async)]
pub fn backup_upload_new(backup: State<SharedBackup>, vault: State<SharedVault>) -> Result<usize, String> {
    // Serialize the decision with manual backup operations. Hold the vault only
    // while building the snapshot, never over a prompt or a network call.
    let mut backup = backup.held();
    let have = backup.backed_up()?;
    let entries = {
        let vault = vault.held();
        let missing = to_send(vault.list().into_iter().map(|e| e.address).collect(), &have, &vault.local_only());
        if missing.is_empty() {
            return Ok(0);
        }
        vault.copies(&missing)?
    };
    backup.upload(entries)
}

/// Puts keys from the backup into the local vault. Returns how many were new to it.
#[tauri::command(async)]
pub fn backup_restore(backup: State<SharedBackup>, vault: State<SharedVault>, addresses: Vec<String>) -> Result<usize, String> {
    let entries = backup.held().copies(&addresses)?;
    vault.held().add_many(entries)
}

/// Removes these keys from the backup. It takes the vault password, like deleting a key from the
/// vault: for a key that is only in the backup, this is the last copy.
#[tauri::command(async)]
pub fn backup_remove(backup: State<SharedBackup>, vault: State<SharedVault>, addresses: Vec<String>, password: String) -> Result<usize, String> {
    let password = Zeroizing::new(password);
    vault.held().check(&password)?;
    backup.held().remove(&addresses, |chunk| vault.held().set_local_only(chunk, true))
}

/// What automatic backup sends: the vault's keys that the backup lacks, minus the ones the user
/// took out of the backup on purpose.
fn to_send(vault: Vec<String>, have: &HashSet<String>, local_only: &HashSet<String>) -> Vec<String> {
    vault.into_iter().filter(|a| !have.contains(a) && !local_only.contains(a)).collect()
}

#[tauri::command(async)]
pub fn backup_password(backup: State<SharedBackup>, current: String, password: String) -> Result<(), String> {
    let (current, password) = (Zeroizing::new(current), Zeroizing::new(password));
    backup.held().change_password(&current, &password, vault::DEFAULT_KDF)
}

/// A new VanityCloud recovery key in place of the old one. Takes the VanityCloud password.
#[tauri::command(async)]
pub fn backup_renew_recovery(backup: State<SharedBackup>, password: String) -> Result<String, String> {
    let password = Zeroizing::new(password);
    crate::making_key(|| backup.held().renew_recovery(&password))
}

#[tauri::command(async)]
pub fn backup_delete_account(backup: State<SharedBackup>, vault: State<SharedVault>, password: String) -> Result<(), String> {
    let password = Zeroizing::new(password);
    backup.held().delete_account(&password)?;
    let _ = vault.held().set_cloud_account(None);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn automatic_backup_leaves_keys_taken_out_of_the_backup_alone() {
        let set = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<HashSet<String>>();
        let vault = vec!["a".to_string(), "b".to_string(), "c".to_string(), "d".to_string()];
        // "a" is backed up already, "c" was removed from the backup on purpose.
        assert_eq!(to_send(vault.clone(), &set(&["a"]), &set(&["c"])), ["b", "d"]);
        assert_eq!(to_send(vault, &set(&[]), &set(&[])), ["a", "b", "c", "d"]);
    }
    use ed25519_dalek::SigningKey;
    use std::collections::{BTreeMap, HashMap};
    use std::sync::Arc;

    const FAST: Kdf = Kdf { m_kib: 64, t: 1, p: 1 };
    /// No connection: the request never left this PC.
    const OFFLINE: &str = "Could not connect.";
    const PW: &str = "plum-Trombone-41-glacier-kite";
    const PW2: &str = "walrus-Lantern-88-orbit-fig";

    /// A stand-in server that lives in memory and follows the same rules as the real one.
    #[derive(Default)]
    struct Fake {
        accounts: Vec<Value>,
        entries: HashMap<String, BTreeMap<String, Value>>,
        sessions: HashMap<String, String>,
        tokens: u32,
        /// When set, prelogin answers with these settings whatever the account says.
        force_kdf: Option<Value>,
        /// How many of the next answers get lost on their way back.
        lose: u32,
        /// While set, every call fails with this.
        fail: Option<(u16, &'static str)>,
        cancel_after: Option<usize>,
        /// Shared benchmarks, one row each.
        speeds: Vec<Value>,
    }
    #[derive(Clone, Default)]
    struct Server(Arc<Mutex<Fake>>);

    impl Fake {
        fn open(&mut self, account: &str) -> Value {
            self.tokens += 1;
            let token = format!("token-{}", self.tokens);
            self.sessions.insert(token.clone(), account.to_string());
            json!({ "token": token })
        }
        fn by_name(&mut self, name: &Value) -> Option<&mut Value> {
            self.accounts.iter_mut().find(|a| a["username"] == *name)
        }
    }

    impl Wire for Server {
        fn call_after(&self, path: &str, token: Option<&str>, b: Value, before: &dyn Fn() -> Result<(), String>) -> Result<Value, WireError> {
            if let Some(ref mut n) = self.0.held().cancel_after {
                if *n == 0 {
                    return Err(WireError::unsent(CANCELLED));
                }
                *n -= 1;
            }
            before().map_err(WireError::unsent)?;
            let mut guard = self.0.lock().unwrap();
            let f = &mut *guard;
            let fail = |status, message: &str| Err(WireError { status, message: message.into(), unsent: [CANCELLED, OFFLINE].contains(&message) });
            if let Some((status, message)) = f.fail {
                return fail(status, message);
            }
            let who = token.and_then(|t| f.sessions.get(t).cloned());
            match path {
                "prelogin" => {
                    let forced = f.force_kdf.clone();
                    let (salt, kdf) = match f.by_name(&b["username"]) {
                        Some(a) => (a["salt"].clone(), a["kdf"].clone()),
                        None => (json!(B64.encode([9u8; 16])), kdf_json(FAST)),
                    };
                    return Ok(json!({ "salt": salt, "kdf": forced.unwrap_or(kdf) }));
                }
                "register" => {
                    if f.by_name(&b["username"]).is_some() {
                        return fail(409, "That username is taken.");
                    }
                    let id = b["account_id"].as_str().unwrap().to_string();
                    f.accounts.push(b);
                    if f.lose > 0 {
                        f.lose -= 1;
                        return fail(0, "Could not reach the VanityCloud server.");
                    }
                    return Ok(f.open(&id));
                }
                "login" if f.lose > 0 => {
                    f.lose -= 1;
                    return fail(0, "Could not reach the VanityCloud server.");
                }
                "login" => {
                    let Some(a) = f.by_name(&b["username"]).filter(|a| a["auth_key"] == b["auth_key"]).map(|a| a.clone()) else {
                        return fail(401, "Wrong username or password.");
                    };
                    let mut r = f.open(a["account_id"].as_str().unwrap());
                    r["account_id"] = a["account_id"].clone();
                    r["wrapped_key"] = a["wrapped_key"].clone();
                    return Ok(r);
                }
                "recover/start" | "recover/finish" => {
                    let Some(a) = f.by_name(&b["username"]).filter(|a| a["recovery_auth"] == b["recovery_auth"]) else {
                        return fail(401, "That username and recovery key do not belong together.");
                    };
                    if path == "recover/start" {
                        return Ok(json!({ "account_id": a["account_id"], "wrapped_key_recovery": a["wrapped_key_recovery"] }));
                    }
                    for k in ["salt", "kdf", "auth_key", "wrapped_key"] {
                        a[k] = b[k].clone();
                    }
                    let id = a["account_id"].as_str().unwrap().to_string();
                    f.sessions.retain(|_, v| *v != id);
                    if f.lose > 0 {
                        f.lose -= 1;
                        return fail(0, "No answer.");
                    }
                    return Ok(f.open(&id));
                }
                "speed" => {
                    if !f.speeds.iter().any(|row| row["run"] == b["run"]) {
                        f.speeds.push(b);
                    }
                    if f.lose > 0 {
                        f.lose -= 1;
                        return fail(0, "No answer.");
                    }
                    return Ok(json!({ "ok": true }));
                }
                _ => {}
            }
            let Some(id) = who else { return fail(401, "You are signed out. Sign in again.") };
            match path {
                "logout" => {
                    f.sessions.remove(token.unwrap());
                    Ok(json!({}))
                }
                "recovery" => {
                    let a = f.accounts.iter_mut().find(|a| a["account_id"] == id.as_str()).unwrap();
                    if a["auth_key"] != b["auth_key"] {
                        return fail(403, "Wrong password.");
                    }
                    for name in ["recovery_auth", "wrapped_key_recovery"] {
                        a[name] = b[name].clone();
                    }
                    if f.lose > 0 {
                        f.lose -= 1;
                        return fail(0, "No answer.");
                    }
                    Ok(json!({}))
                }
                "password" | "account/delete" => {
                    let a = f.accounts.iter_mut().find(|a| a["account_id"] == id.as_str()).unwrap();
                    if a["auth_key"] != b["auth_key"] {
                        return fail(403, "Wrong password.");
                    }
                    f.sessions.retain(|_, v| *v != id);
                    if path == "password" {
                        for (to, from) in [("salt", "salt"), ("kdf", "kdf"), ("auth_key", "new_auth_key"), ("wrapped_key", "wrapped_key")] {
                            a[to] = b[from].clone();
                        }
                    } else {
                        f.accounts.retain(|a| a["account_id"] != id.as_str());
                        f.entries.remove(&id);
                    }
                    if f.lose > 0 {
                        f.lose -= 1;
                        return fail(0, "No answer.");
                    }
                    Ok(if path == "password" { f.open(&id) } else { json!({}) })
                }
                "entries/list" => {
                    // Small pages, so the paging is exercised.
                    let after = b["after"].as_str().unwrap_or("").to_string();
                    let all: Vec<Value> = f.entries.entry(id).or_default().iter().filter(|(k, _)| **k > after).map(|(_, v)| v.clone()).collect();
                    // Exercise pagination, but still fit a full account within MAX_PAGES.
                    const PAGE: usize = 25;
                    Ok(json!({ "entries": all[..all.len().min(PAGE)], "more": all.len() > PAGE }))
                }
                "entries/put" => {
                    let list = b["entries"].as_array().unwrap();
                    assert!(list.len() <= PER_CALL);
                    for e in list {
                        f.entries.entry(id.clone()).or_default().insert(e["id"].as_str().unwrap().to_string(), e.clone());
                    }
                    Ok(json!({ "stored": list.len() }))
                }
                "entries/delete" => {
                    for i in b["ids"].as_array().unwrap() {
                        f.entries.entry(id.clone()).or_default().remove(i.as_str().unwrap());
                    }
                    Ok(json!({}))
                }
                _ => fail(404, "Not found."),
            }
        }
    }

    fn entry(seed_byte: u8) -> Entry {
        let seed = Secret::of(&[seed_byte; 32]);
        let public = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        let view = EntryView { address: bs58::encode(public).into_string(), prefix_len: 3, suffix_len: 0, tries: 42, at: 1_700_000_000_000 + seed_byte as u64 };
        Entry { view, seed }
    }
    fn entries(n: u8) -> Vec<Entry> {
        (1..=n).map(entry).collect()
    }
    fn client(server: &Server) -> Backup {
        Backup::new(Box::new(server.clone()))
    }
    fn addresses(l: &Listing) -> Vec<String> {
        l.entries.iter().map(|e| e.address.clone()).collect()
    }

    /// The whole journey through `wire`: used with the in-memory server and with a real one.
    fn journey(make: &dyn Fn() -> Backup, name: &str, kdf: Kdf) {
        let mut b = make();
        assert!(b.register(name, "password1", kdf).is_err());
        assert!(b.register("x", PW, kdf).is_err());
        assert!(b.register("tedkj", PW, kdf).unwrap_err().contains("6 to 32"));
        assert!(b.register("someone@example.com", PW, kdf).unwrap_err().contains("email"));
        let recovery = b.register(name, PW, kdf).unwrap();
        assert_eq!(recovery.len(), 39);
        assert_eq!(b.username(), Some(name));
        assert!(make().register(name, PW, kdf).unwrap_err().contains("taken"));
        assert_eq!(b.upload(entries(7)).unwrap(), 7);
        // Backing the same keys up again changes nothing.
        b.upload(entries(3)).unwrap();
        b.logout();
        assert!(b.list().is_err());

        // Another PC: wrong password, then the right one.
        let mut b = make();
        assert!(b.login(name, PW2).unwrap_err().contains("Wrong username or password"));
        assert!(b.login("nobody-here", PW).unwrap_err().contains("Wrong username or password"));
        b.login(&name.to_uppercase(), PW).unwrap();
        let listing = b.list().unwrap();
        assert_eq!((listing.entries.len(), listing.unreadable), (7, 0));
        assert_eq!(listing.entries[0].address, entry(7).view.address, "newest first");
        let back = b.copies(&addresses(&listing)).unwrap();
        assert!(back.iter().all(|e| e.is_consistent()));
        assert_eq!(back.iter().find(|e| e.view == entry(4).view).unwrap().seed[..], [4u8; 32]);

        // Remove one, then change the password.
        b.remove(&[entry(2).view.address], |_| Ok(())).unwrap();
        assert_eq!(b.list().unwrap().entries.len(), 6);
        assert!(b.change_password(PW2, PW2, kdf).unwrap_err().contains("Wrong password"));
        assert!(b.change_password(PW, "abc", kdf).is_err());
        b.change_password(PW, PW2, kdf).unwrap();
        assert_eq!(b.list().unwrap().entries.len(), 6);
        assert!(make().login(name, PW).is_err());

        // Forgotten password: the recovery key sets a new one and the keys are still readable.
        let mut b = make();
        assert!(b.recover(name, "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA", PW, kdf).is_err());
        assert!(b.recover(name, "nonsense", PW, kdf).is_err());
        assert!(b.recover(name, &recovery, "abc", kdf).is_err());
        b.recover(name, &recovery.to_lowercase().replace('-', " "), PW, kdf).unwrap();
        assert_eq!(b.list().unwrap().entries.len(), 6);
        assert!(make().login(name, PW2).is_err());

        // A new recovery key takes the password, and the old one stops working. The session stays.
        assert!(b.renew_recovery(PW2).unwrap_err().contains("Wrong password"));
        let renewed = b.renew_recovery(PW).unwrap();
        assert_eq!(b.list().unwrap().entries.len(), 6);
        assert!(make().recover(name, &recovery, PW2, kdf).is_err());
        make().recover(name, &renewed, PW2, kdf).unwrap();
        let mut b = make();
        b.recover(name, &renewed, PW, kdf).unwrap();
        assert_eq!(b.list().unwrap().entries.len(), 6);

        // Deleting the account needs the password and leaves nothing behind.
        assert!(b.delete_account(PW2).unwrap_err().contains("Wrong password"));
        b.delete_account(PW).unwrap();
        assert_eq!(b.username(), None);
        assert!(make().login(name, PW).is_err());
    }

    #[test]
    fn a_sign_up_without_a_connection_leaves_no_doubt_about_an_account() {
        let server = Server::default();
        let fail = |what: Option<(u16, &'static str)>| server.0.lock().unwrap().fail = what;
        let mut b = client(&server);
        fail(Some((0, OFFLINE)));
        assert_eq!(b.register("tester", PW, FAST).unwrap_err(), OFFLINE);
        assert!(b.unconfirmed.is_empty());
        // After a try whose answer got lost, the doubt stays until a try gets through.
        fail(Some((0, "No answer.")));
        assert!(b.register("tester", PW, FAST).unwrap_err().contains("may have been made"));
        fail(Some((0, OFFLINE)));
        assert!(b.register("tester", PW, FAST).unwrap_err().contains("may have been made"));
        fail(None);
        b.register("tester", PW, FAST).unwrap();
    }

    #[test]
    fn a_lost_answer_to_a_new_password_or_a_deletion_says_what_may_have_happened() {
        let server = Server::default();
        let lose = |n: u32| server.0.lock().unwrap().lose = n;
        let mut b = client(&server);
        let recovery = b.register("tester", PW, FAST).unwrap();
        // The server made the change, and the new password is the one that works.
        lose(1);
        assert!(b.change_password(PW, PW2, FAST).unwrap_err().ends_with(NEW_PASSWORD_IN_DOUBT));
        assert!(client(&server).login("tester", PW).is_err());
        b.login("tester", PW2).unwrap();
        // The same with the recovery key.
        lose(1);
        assert!(client(&server).recover("tester", &recovery, PW, FAST).unwrap_err().ends_with(NEW_PASSWORD_IN_DOUBT));
        b.login("tester", PW).unwrap();
        // A server that said no, and a request the user cancelled, leave no doubt.
        assert_eq!(b.change_password(PW2, PW2, FAST).unwrap_err(), "Wrong password.");
        server.0.lock().unwrap().cancel_after = Some(1);
        assert_eq!(b.change_password(PW, PW2, FAST).unwrap_err(), CANCELLED);
        server.0.lock().unwrap().cancel_after = None;
        lose(1);
        assert!(b.delete_account(PW).unwrap_err().contains("may be deleted all the same"));
        assert!(b.login("tester", PW).is_err());
    }

    #[test]
    fn a_lost_answer_to_a_new_recovery_key_says_so_and_a_second_try_settles_it() {
        let server = Server::default();
        let mut b = client(&server);
        b.register("tester", PW, FAST).unwrap();
        server.0.lock().unwrap().lose = 1;
        assert!(b.renew_recovery(PW).unwrap_err().contains("may have stopped working"));
        // Still said when the next try doesn't get that far, and not any more once one works.
        server.0.lock().unwrap().fail = Some((0, CANCELLED));
        assert!(b.renew_recovery(PW).unwrap_err().contains("may have stopped working"));
        server.0.lock().unwrap().fail = None;
        let recovery = b.renew_recovery(PW).unwrap();
        assert!(!b.renew_recovery(PW2).unwrap_err().contains("may have stopped working"));
        client(&server).recover("tester", &recovery, PW2, FAST).unwrap();
    }

    #[test]
    fn the_whole_journey() {
        let server = Server::default();
        journey(&|| client(&server), "tester", FAST);
        let f = server.0.lock().unwrap();
        assert!(f.accounts.is_empty() && f.entries.is_empty());
    }

    #[test]
    fn the_server_holds_nothing_readable() {
        let server = Server::default();
        let mut b = client(&server);
        let recovery = b.register("tester", PW, FAST).unwrap();
        b.upload(entries(5)).unwrap();
        let held = {
            let f = server.0.lock().unwrap();
            format!("{:?} {:?}", f.accounts, f.entries)
        };
        let e = entry(3);
        let secret = bs58::encode([[3u8; 32].as_slice(), &bs58::decode(&e.view.address).into_vec().unwrap()].concat()).into_string();
        for needle in [PW, recovery.as_str(), e.view.address.as_str(), secret.as_str(), &B64.encode([3u8; 32]), &hex(&[3u8; 32])] {
            assert!(!held.contains(needle), "the server can read {needle}");
        }
        // The vault key itself is not there either: it is only there wrapped.
        let key = b.session.as_ref().unwrap().key.clone();
        assert!(!held.contains(&B64.encode(&key[..])));
    }

    #[test]
    fn boxes_that_were_moved_or_changed_are_not_trusted() {
        let server = Server::default();
        let mut b = client(&server);
        b.register("tester", PW, FAST).unwrap();
        b.upload(entries(5)).unwrap();
        let mine = b.session.as_ref().unwrap().account_id.clone();
        let mut other = client(&server);
        other.register("evelyn", PW, FAST).unwrap();
        other.upload(vec![entry(99)]).unwrap();
        let theirs = other.session.as_ref().unwrap().account_id.clone();
        {
            let mut f = server.0.lock().unwrap();
            let foreign = f.entries[&theirs].values().next().unwrap().clone();
            let boxes = f.entries.get_mut(&mine).unwrap();
            let ids: Vec<String> = boxes.keys().cloned().collect();
            // Swap the contents of two boxes, and plant a box from another account.
            let (a, c) = (boxes[&ids[0]].clone(), boxes[&ids[1]].clone());
            boxes.get_mut(&ids[0]).unwrap()["ct"] = c["ct"].clone();
            boxes.get_mut(&ids[0]).unwrap()["nonce"] = c["nonce"].clone();
            boxes.get_mut(&ids[1]).unwrap()["ct"] = a["ct"].clone();
            boxes.get_mut(&ids[1]).unwrap()["nonce"] = a["nonce"].clone();
            let mut planted = foreign;
            planted["id"] = json!("ffffffffffffffff");
            boxes.insert("ffffffffffffffff".into(), planted);
        }
        let listing = b.list().unwrap();
        assert_eq!((listing.entries.len(), listing.unreadable), (3, 3));
        assert!(b.copies(&[entry(99).view.address]).is_err());
    }

    #[test]
    fn a_server_cannot_weaken_the_password_step_or_swap_the_key() {
        let server = Server::default();
        client(&server).register("tester", PW, FAST).unwrap();
        server.0.lock().unwrap().force_kdf = Some(json!({ "m_kib": 4, "t": 1, "p": 1 }));
        assert!(client(&server).login("tester", PW).unwrap_err().contains("does not accept"));
        server.0.lock().unwrap().force_kdf = None;
        // The server hands out another account's wrapped key.
        client(&server).register("evelyn", PW, FAST).unwrap();
        {
            let mut f = server.0.lock().unwrap();
            let eve = f.accounts[1]["wrapped_key"].clone();
            f.accounts[0]["wrapped_key"] = eve;
        }
        assert!(client(&server).login("tester", PW).unwrap_err().contains("does not open"));
    }

    #[test]
    fn a_lost_answer_does_not_lose_the_recovery_key() {
        for lose in [1, 2] {
            let server = Server::default();
            let mut b = client(&server);
            server.0.lock().unwrap().lose = lose;
            // One lost answer: the app signs in to the account it just made. Two: the user is
            // asked to try again, and the second try finds the same account.
            let recovery = b.register("tester", PW, FAST).or_else(|e| {
                assert!(e.contains("Try again with the same username"), "{e}");
                b.register("tester", PW, FAST)
            });
            b.upload(entries(2)).unwrap();
            assert_eq!(server.0.lock().unwrap().accounts.len(), 1);
            let mut other = client(&server);
            other.recover("tester", &recovery.unwrap(), PW2, FAST).unwrap();
            assert_eq!(other.list().unwrap().entries.len(), 2);
        }
        // The retry is called off, or the server stumbles, or the user signs in instead: the key
        // is still there for the next one.
        for sign_in in [false, true] {
            let server = Server::default();
            let mut b = client(&server);
            server.0.lock().unwrap().lose = 2;
            b.register("tester", PW, FAST).unwrap_err();
            server.0.lock().unwrap().fail = Some((0, CANCELLED));
            b.register("tester", PW, FAST).unwrap_err();
            server.0.lock().unwrap().fail = Some((500, "Something went wrong."));
            b.register("tester", PW, FAST).unwrap_err();
            server.0.lock().unwrap().fail = None;
            let recovery = if sign_in { b.login("tester", PW).unwrap().expect("the key was never shown") } else { b.register("tester", PW, FAST).unwrap() };
            client(&server).recover("tester", &recovery, PW2, FAST).unwrap();
            assert_eq!(b.login("tester", PW2).unwrap(), None);
        }
        // Somebody else's account under that name is still just taken.
        let server = Server::default();
        client(&server).register("tester", PW2, FAST).unwrap();
        assert!(client(&server).register("tester", PW, FAST).unwrap_err().contains("taken"));
    }

    #[test]
    fn a_dead_session_signs_the_app_out() {
        let server = Server::default();
        let mut b = client(&server);
        b.register("tester", PW, FAST).unwrap();
        server.0.lock().unwrap().sessions.clear();
        assert!(b.upload(entries(1)).unwrap_err().contains("signed out"));
        assert_eq!(b.username(), None);
    }

    #[test]
    fn cancelled_batches_change_only_the_confirmed_exclusions() {
        let server = Server::default();
        let mut b = client(&server);
        b.register("tester", PW, FAST).unwrap();
        let many = entries(201);
        let all: Vec<_> = many.iter().map(|e| e.view.address.clone()).collect();
        b.upload(many).unwrap();
        let marks = Mutex::new(HashSet::<String>::new());
        let mark = |chunk: &[String]| {
            marks.held().extend(chunk.iter().cloned());
            Ok(())
        };

        server.0.held().cancel_after = Some(0);
        assert_eq!(b.remove(&all, mark).unwrap_err(), CANCELLED);
        assert!(marks.held().is_empty());
        assert_eq!(b.backed_up().unwrap().len(), 201);

        server.0.held().cancel_after = Some(1);
        assert!(b.remove(&all, mark).unwrap_err().contains("first 200"));
        assert_eq!(*marks.held(), all[..PER_CALL].iter().cloned().collect::<HashSet<_>>());
        assert_eq!(b.backed_up().unwrap(), HashSet::from([all[200].clone()]));
        server.0.held().cancel_after = None;
        assert_eq!(addresses(&b.list().unwrap()), all[200..]);
        assert_eq!(b.remove(&all[200..], |_| Err("write failed".into())).unwrap_err(), "write failed");
        assert_eq!(addresses(&b.list().unwrap()), all[200..], "failed local save must not send");
    }

    #[test]
    fn a_partial_manual_upload_clears_only_confirmed_marks() {
        let server = Server::default();
        let mut b = client(&server);
        b.register("tester", PW, FAST).unwrap();
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target").join(format!("manual-batch-{}.json", std::process::id()));
        let mut v = vault::Vault::new(path.clone());
        v.create(PW, FAST).unwrap();
        v.add_many(entries(201)).unwrap();
        let all: Vec<_> = entries(201).into_iter().map(|e| e.view.address).collect();
        v.set_local_only(&all, true).unwrap();
        let vault = Arc::new(Mutex::new(v));
        server.0.held().cancel_after = Some(1);
        assert!(b.upload_batches(entries(201), Some(&vault)).unwrap_err().contains("first 200"));
        assert_eq!(b.backed_up().unwrap().len(), PER_CALL);
        vault.held().lock().unwrap();
        vault.held().unlock(PW).unwrap();
        assert_eq!(vault.held().local_only(), HashSet::from([all[200].clone()]));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_fresh_listing_checks_every_promised_copy() {
        let server = Server::default();
        let mut a = client(&server);
        a.register("tester", PW, FAST).unwrap();
        a.upload(entries(3)).unwrap();
        let all = addresses(&a.list().unwrap());
        let mut b = client(&server);
        b.login("tester", PW).unwrap();
        b.remove(&all[..1], |_| Ok(())).unwrap();
        assert_eq!(a.backed_up().unwrap().len(), 3);
        assert_eq!(a.missing(&all).unwrap(), 1);
        server.0.held().fail = Some((0, "offline"));
        assert_eq!(a.missing(&all).unwrap_err(), "offline");
    }

    #[test]
    fn large_batches_are_split() {
        let server = Server::default();
        let mut b = client(&server);
        b.register("tester", PW, FAST).unwrap();
        // A full account fills all 40 test pages. Each upload is at most 200 entries.
        let many: Vec<Entry> = (0..1000u32)
            .map(|i| {
                let mut seed = Secret::of(&[0u8; 32]);
                seed[..4].copy_from_slice(&i.to_le_bytes());
                let address = bs58::encode(SigningKey::from_bytes(&seed).verifying_key().to_bytes()).into_string();
                Entry { view: EntryView { address, prefix_len: 0, suffix_len: 3, tries: 1, at: i as u64 }, seed }
            })
            .collect();
        let all: Vec<String> = many.iter().map(|e| e.view.address.clone()).collect();
        assert_eq!(b.upload(many).unwrap(), 1000);
        assert_eq!(b.list().unwrap().entries.len(), 1000);
        b.remove(&all[..300], |_| Ok(())).unwrap();
        assert_eq!(b.list().unwrap().entries.len(), 700);
    }

    /// The same journey over real HTTP. VV_TEST_API says where: a server on this PC
    /// (`wrangler dev` in `api`), or the real one, where the test makes one account with a random
    /// name and deletes it again at the end.
    #[test]
    #[ignore]
    fn the_whole_journey_over_http() {
        let Ok(url) = std::env::var("VV_TEST_API") else {
            eprintln!("VV_TEST_API is not set, so this was skipped");
            return;
        };
        assert!(url.starts_with("http://127.0.0.1:") || url == API, "this test only talks to this PC or the real backup server");
        let name = format!("journey-{}", hex(&random::<4>()));
        // The real server takes nothing cheaper than the settings the app uses.
        journey(&|| Backup::new(Box::new(Http::new(&url))), &name, vault::DEFAULT_KDF);
    }

    /// Makes the public demo account on the real server, for the site's "what the server sees":
    /// one vanity key (ending in "vv") backed up with the app's real code and real password
    /// settings. The password and recovery key are random and thrown away; nobody can open it.
    /// Run only on purpose: VV_DEMO=1.
    #[test]
    #[ignore]
    fn make_the_demo_account() {
        if std::env::var("VV_DEMO").as_deref() != Ok("1") {
            eprintln!("VV_DEMO is not 1, so this was skipped");
            return;
        }
        let (seed, address, tries) = (1u64..)
            .find_map(|n| {
                let seed = Secret::random();
                let a = bs58::encode(SigningKey::from_bytes(&seed).verifying_key().to_bytes()).into_string();
                a.ends_with("vv").then_some((seed, a, n))
            })
            .unwrap();
        let at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
        let entry = Entry { view: EntryView { address: address.clone(), prefix_len: 0, suffix_len: 2, tries, at }, seed };
        let password = format!("demo-{}-Vault", hex(&random::<24>()));
        let mut b = Backup::new(Box::new(Http::new(API)));
        b.register("vanityvault-demo", &password, vault::DEFAULT_KDF).unwrap();
        assert_eq!(b.upload(vec![entry]).unwrap(), 1);
        b.logout();
        println!("demo account made: vanityvault-demo, one key for {address}");
    }

    #[test]
    fn only_the_remembered_account_skips_the_vault_password() {
        assert!(is_known(Some("plum.trombone"), "plum.trombone"));
        assert!(is_known(Some("plum.trombone"), "  Plum.Trombone "));
        assert!(!is_known(Some("plum.trombone"), "plum.trombone2"));
        assert!(!is_known(None, "plum.trombone"));
        assert!(!is_known(Some("plum.trombone"), ""));
    }

    #[test]
    fn a_sign_in_under_the_remembered_name_must_be_the_remembered_account() {
        // The same account: no vault password needed.
        assert!(!unproven(Some(("ted.vault", "aa11")), Some("ted.vault"), Some("aa11")));
        // An account made later under the same name has another key, so another mark.
        assert!(unproven(Some(("ted.vault", "bb22")), Some("ted.vault"), Some("aa11")));
        // A vault that remembered its account by name only can't tell: it asks, once.
        assert!(unproven(Some(("ted.vault", "aa11")), Some("ted.vault"), None));
        // Another name, or no remembered account, is `owner`'s to judge, before the sign-in.
        assert!(!unproven(Some(("someone.else", "bb22")), Some("ted.vault"), Some("aa11")));
        assert!(!unproven(Some(("ted.vault", "aa11")), None, None));
        assert!(!unproven(None, Some("ted.vault"), Some("aa11")));
    }

    #[test]
    fn a_shared_speed_whose_answer_got_lost_is_in_doubt_and_stored_once() {
        let server = Server::default();
        let backup = client(&server);
        let score = json!({ "card": "Test Card", "benchmark_rate": 157_000_000, "run": "00ff" });
        // Turned down in the Send window: nothing left this PC.
        server.0.lock().unwrap().cancel_after = Some(0);
        let e = backup.share(score.clone()).unwrap_err();
        assert!(!e.unclear() && e.message == CANCELLED);
        assert_eq!(server.0.lock().unwrap().speeds.len(), 0);
        server.0.lock().unwrap().cancel_after = None;
        // Stored, and the answer lost.
        server.0.lock().unwrap().lose = 1;
        assert!(backup.share(score.clone()).unwrap_err().unclear());
        assert_eq!(server.0.lock().unwrap().speeds.len(), 1);
        backup.share(score.clone()).unwrap();
        assert_eq!(server.0.lock().unwrap().speeds, [score]);
        // A server that breaks may have stored it first. One that says no has not.
        for (status, unclear) in [(500, true), (503, true), (400, false), (429, false)] {
            server.0.lock().unwrap().fail = Some((status, "why"));
            assert_eq!(backup.share(json!({})).unwrap_err().unclear(), unclear, "{status}");
        }
    }

    /// The real transport: no connection means nothing was sent, a connection that breaks after
    /// the request went out means nobody knows.
    #[test]
    fn the_transport_tells_not_sent_from_not_answered() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let mut got = Vec::new();
            for answer in ["", "HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\n{\"ok\":tr", "HTTP/1.1 429 Too Many\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"error\":\"full\"}"] {
                let (mut socket, _) = listener.accept().unwrap();
                let mut buf = [0u8; 2048];
                let mut text = String::new();
                while !text.contains("\"run\"") {
                    let n = socket.read(&mut buf).unwrap();
                    assert!(n > 0);
                    text.push_str(&String::from_utf8_lossy(&buf[..n]));
                }
                got.push(text);
                socket.write_all(answer.as_bytes()).unwrap();
            }
            got
        });
        let http = Http::new(&base);
        let send = || http.call("speed", None, json!({ "run": "00ff" })).unwrap_err();
        let lost = send();
        assert!(lost.unclear() && lost.message.starts_with("No answer came back"), "{lost:?}");
        let half = send();
        assert!(half.unclear() && half.message == BAD_ANSWER, "{half:?}");
        let refused = send();
        assert!(!refused.unclear() && refused.status == 429, "{refused:?}");
        assert_eq!(server.join().unwrap().len(), 3);
        // Nobody listens there any more.
        let closed = send();
        assert!(closed.unsent && !closed.unclear() && closed.message.starts_with("Could not reach"), "{closed:?}");
    }

    #[test]
    fn nothing_is_asked_before_the_vault_opens_or_after_it_locks() {
        let ask = Ask::default();
        let no_prompt = |_| panic!("unexpected prompt");
        assert!(!ask.approve("entries/list", Duration::ZERO, no_prompt, |_| {}));
        ask.reopen();
        assert!(ask.approve("login", Duration::ZERO, |id| { ask.answer(id, true, true); true }, |_| {}));
        assert!(ask.approve("entries/put", Duration::ZERO, no_prompt, |_| {}));
        assert!(!ask.approve("speed", Duration::ZERO, |id| { ask.answer(id, false, true); true }, |_| {}));
        drop(ask.close());
        assert!(!ask.is_open());
        assert!(!ask.prompts.held().trusted);
    }

    #[test]
    fn a_quick_unlock_waits_for_the_previous_job_to_finish() {
        let ask = Ask::default();
        ask.reopen();
        let closing = ask.close();
        ask.reopen();
        assert!(!ask.approve("entries/list", Duration::ZERO, |_| panic!(), |_| {}));
        assert!(!ask.approve("entries/delete", Duration::ZERO, |_| panic!(), |_| {}));
        drop(closing);
        assert!(ask.is_open());
        assert!(ask.approve("entries/list", Duration::ZERO, |_| panic!(), |_| {}));
    }

    #[test]
    fn timeout_and_lock_retire_the_prompt_and_its_trust() {
        let ask = Ask::default();
        ask.reopen();
        let mut dismissed = None;
        assert!(!ask.approve("login", Duration::ZERO, |_| true, |id| dismissed = Some(id)));
        ask.answer(dismissed.unwrap(), true, true);
        assert!(!ask.prompts.held().trusted);
        assert!(!ask.approve("login", Duration::ZERO, |id| {
            ask.answer(id, true, true);
            drop(ask.close());
            ask.reopen();
            true
        }, |_| {}));
        assert!(!ask.prompts.held().trusted);
        assert!(ask.approve("speed", Duration::ZERO, |id| { ask.answer(id, true, true); true }, |_| {}));
        assert!(!ask.prompts.held().trusted);
        assert!(ask.prompts.held().pending.is_empty());
    }
}
