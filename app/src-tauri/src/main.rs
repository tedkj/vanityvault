#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod backup;
mod clip;
mod engine;
mod gpu;
mod list;
mod pattern;
mod single;
mod speed;
mod vault;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use tauri::{Emitter, Manager};

/// Taking a lock that a panicked thread left behind. `Mutex::lock` refuses such a lock for good,
/// which would turn one failed command into a dead app: the idle lock would stop with it, and
/// the vault could never be locked again. The data under the lock is still whole (every change to
/// the vault is finished or not begun when its file is written), so the lock is taken as it is.
pub(crate) trait Held<T> {
    fn held(&self) -> MutexGuard<'_, T>;
}

impl<T> Held<T> for Mutex<T> {
    fn held(&self) -> MutexGuard<'_, T> {
        self.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// The user read what would be lost and closes the app all the same. Giving up a recovery key
/// (`why` is "key") is not giving up found keys: if those can't be written, that is asked next.
#[tauri::command(async)]
fn close_anyway(app: tauri::AppHandle, why: String) {
    if why == "key" {
        let engine = app.state::<engine::Engine>();
        engine.cancel_benchmark();
        engine.stop();
        engine.settle(std::time::Duration::from_secs(3));
        if let Err(e) = app.state::<engine::SharedVault>().held().flush() {
            let _ = app.emit("close-blocked", e);
            return;
        }
    }
    app.exit(0);
}

/// True while a recovery key is on screen that the user has not said they saved. It is shown once,
/// so closing the window then takes a second word (`close-blocked`).
static UNSAVED_KEY: AtomicBool = AtomicBool::new(false);

/// Runs something that makes a recovery key. From the first moment, closing the window asks: the
/// key may be in force before it is on screen. After a success the window takes over
/// (`key_on_screen`).
pub(crate) fn making_key<T>(make: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    UNSAVED_KEY.store(true, Ordering::SeqCst);
    let made = make();
    if made.is_err() {
        UNSAVED_KEY.store(false, Ordering::SeqCst);
    }
    made
}

#[tauri::command]
fn key_on_screen(on: bool) {
    UNSAVED_KEY.store(on, Ordering::SeqCst);
}

/// Opens one of two pages in the default browser, from the About screen: the website or the
/// maker's X profile. The addresses are fixed here; the window can only say which of the two.
#[tauri::command]
fn open_page(page: String) -> Result<(), String> {
    let url = match page.as_str() {
        "site" => "https://vanityvault.no",
        "x" => "https://x.com/tedkjo",
        _ => return Err("Unknown page.".into()),
    };
    single::open_in_browser(url)
}

fn main() {
    // First of all, before any DLL is loaded by name: only from Windows' own folder (single.rs).
    if !single::harden() {
        single::say("VanityVault could not restrict where Windows loads DLLs from, so it did not start.");
        return;
    }
    // A second copy of this program, started by the engine to compile the card's second build
    // without holding up the hunt (see gpu.rs). It does that and exits.
    if std::env::args().nth(1).as_deref() == Some(gpu::SECOND_ARG) {
        std::process::exit(if gpu::build_second().is_ok() { 0 } else { 1 });
    }
    // Two running copies would each keep their own copy of the vault and overwrite each other's
    // finds on disk, so the second one says so and closes.
    let _only = match single::claim() {
        Some(held) => held,
        None => {
            single::say("VanityVault is already open.");
            return;
        }
    };
    // The window is drawn by Microsoft's WebView2 Runtime. Windows 11 has it; a server or a
    // stripped-down Windows 10 may not, and without this the app would close without a word.
    if tauri::webview_version().is_err() {
        single::say(
            "VanityVault needs Microsoft's WebView2 Runtime, and this PC doesn't have it.\n\nGet the \"Evergreen Bootstrapper\" from developer.microsoft.com/microsoft-edge/webview2, install it, and start VanityVault again.",
        );
        return;
    }
    tauri::Builder::default()
        .setup(|app| {
            let path = app.path().app_local_data_dir()?.join("vault.json");
            // The vault's last save counter is remembered in the roaming folder, away from the
            // vault file, so an old vault file that comes back is noticed (see vault.rs).
            let seen = app.path().app_data_dir()?.join("seen.json");
            app.manage::<engine::SharedVault>(Arc::new(Mutex::new(vault::Vault::new(path).remembering(seen))));
            // The backup asks before every request it sends (backup::Asking).
            let ask = backup::SharedAsk::default();
            app.manage(ask.clone());
            let wire = backup::Asking::new(backup::Http::from_env(), ask, app.handle().clone());
            app.manage::<backup::SharedBackup>(Mutex::new(backup::Backup::new(Box::new(wire))));
            let engine = engine::Engine::default();
            if let Some(main) = app.get_webview_window("main") {
                engine.set_focus(main.is_focused().unwrap_or(false));
            }
            engine.warm_up(app.handle().clone());
            engine.watch_idle(app.handle().clone());
            app.manage(engine);
            Ok(())
        })
        // Closing the window while keys exist only in memory (the vault file can't be written):
        // the window stays, and says so. "Close anyway" is the user's to press (`close_anyway`).
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::Focused(focused) = event {
                if let Some(engine) = window.try_state::<engine::Engine>() {
                    engine.set_focus(*focused);
                }
            }
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                let app = window.app_handle();
                if UNSAVED_KEY.load(Ordering::SeqCst) {
                    api.prevent_close();
                    let _ = app.emit("close-blocked", "key");
                    return;
                }
                let engine = app.state::<engine::Engine>();
                engine.cancel_benchmark();
                engine.stop();
                // A thread may be in its last batch with a find in it: give it a moment.
                engine.settle(std::time::Duration::from_secs(3));
                if let Err(why) = app.state::<engine::SharedVault>().held().flush() {
                    api.prevent_close();
                    let _ = app.emit("close-blocked", why);
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            close_anyway,
            key_on_screen,
            open_page,
            engine::about,
            engine::engine_details,
            engine::engine_set_profile,
            engine::engine_retune,
            engine::engine_benchmark,
            engine::engine_cancel_benchmark,
            engine::engine_share,
            engine::engine_keep_private,
            engine::engine_touch,
            engine::hunt_estimate,
            engine::hunt_start,
            engine::hunt_stop,
            engine::password_check,
            engine::vault_status,
            engine::vault_create,
            engine::vault_unlock,
            engine::vault_accept,
            engine::vault_recover,
            engine::vault_renew_recovery,
            engine::vault_lock,
            engine::vault_set_aside,
            engine::vault_list,
            engine::vault_check,
            engine::vault_destroy,
            engine::vault_secret,
            engine::vault_export,
            engine::vault_delete,
            backup::backup_status,
            backup::backup_register,
            backup::backup_login,
            backup::backup_recover,
            backup::backup_logout,
            backup::backup_forget,
            backup::backup_list,
            backup::backup_upload,
            backup::backup_upload_new,
            backup::backup_restore,
            backup::backup_remove,
            backup::backup_password,
            backup::backup_renew_recovery,
            backup::backup_delete_account,
            backup::net_answer,
            clip::copy_private,
            engine::vault_copy_secret,
        ])
        .build(tauri::generate_context!())
        .expect("VanityVault failed to start")
        .run(|app, event| {
            // Closing the app in the middle of a hunt: stop it, then write any finds that were
            // still waiting for the vault's next save.
            if let tauri::RunEvent::Exit = event {
                let engine = app.state::<engine::Engine>();
                engine.cancel_benchmark();
                engine.stop();
                // A thread may be in its last batch with a find in it: give it a moment.
                engine.settle(std::time::Duration::from_secs(3));
                let _ = app.state::<engine::SharedVault>().held().flush();
                clip::clear_now();
            }
        });
}
