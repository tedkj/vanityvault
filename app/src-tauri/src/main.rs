#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod backup;
mod clip;
mod engine;
mod gpu;
mod list;
mod pattern;
mod single;
mod vault;

use std::sync::{Arc, Mutex};
use tauri::Manager;

fn main() {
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
            engine.warm_up(app.handle().clone());
            engine.watch_idle(app.handle().clone());
            app.manage(engine);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            engine::about,
            engine::engine_details,
            engine::engine_retune,
            engine::engine_share,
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
            engine::vault_lock,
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
                app.state::<engine::Engine>().stop();
                if let Ok(mut vault) = app.state::<engine::SharedVault>().lock() {
                    let _ = vault.flush();
                }
            }
        });
}
