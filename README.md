# VanityVault

**Your own Solana vanity address, made on your own PC.**

VanityVault is a free Windows app that finds a Solana address starting or ending with a word you
choose, like one ending in `moon`. It makes the keys on your PC and keeps them in an encrypted vault
there. Your private key never passes through a website or a server, so nobody else sees it unless
you show it to them.

[Website](https://vanityvault.no) · [Download](https://github.com/tedkj/vanityvault/releases/latest)

## Download

Get it from the [latest release](https://github.com/tedkj/vanityvault/releases/latest), as an
installer (`..._x64-setup.exe`) or as a portable exe that needs no installing (`..._portable.exe`).
Both hold the same program and keep the vault in the same place. It needs Windows 10 or 11, and
the installer installs for your Windows user only, so no admin rights are needed.

The window is drawn by Microsoft's WebView2 Runtime, which Windows 11 and current Windows 10 have.
On a PC without it (a server, a stripped-down Windows), the installer and the app both say so and
point to Microsoft's download.

Both files are code signed. Windows shows the publisher as "Open Source Developer Ted Kenneth
Johansen" (the certificate's standard wording of the maker's full name). The certificate is new, so
Windows may say "Windows protected your PC" for a while: click "More info", check the publisher,
then "Run anyway". If it says "Unknown publisher", don't run it.

The certificate is from Certum, and its SHA-1 thumbprint is
`852FB4BA6F963983E6C916EDC4D94DC36C597E45`. The signature check below prints it.

To double-check your download, run this in PowerShell. The hash should match the one on the release
page, and the signature should say `Valid`:

```powershell
Get-FileHash .\VanityVault_0.4.3_x64-setup.exe
Get-AuthenticodeSignature .\VanityVault_0.4.3_x64-setup.exe | Format-List
```

## How your keys stay safe

- **Made on your PC, from strong randomness.** On the processor, every key is its own draw from
  Windows' secure random source. On the graphics card, every batch gets a fresh 32-byte key from
  that source, and the batch's keys are that key's ChaCha20 stream. Either way no key says
  anything about another: someone who learns one of your secret keys learns nothing about the
  rest. The app never connects to Solana, never signs anything and never holds funds. Hunting
  works offline.
- **The graphics card is not trusted, for the match or for the key.** The card reports which
  key of a batch matched, with its own copy of that key. The processor makes the key again
  itself, from the batch's random key and the reported place in the batch, refuses a card whose
  copy differs, and separate code (the audited `ed25519-dalek` library) rebuilds the address from it before
  it is kept. So a key in your vault is one the processor made from Windows' randomness and
  checked, whatever a driver or a card did. At startup the app also checks 1,024 keys and 1,024
  seeds from the card against the processor, and won't use a card that disagrees.
- **Locked in a vault.** The vault is one encrypted file on your PC, opened with your vault password
  (Argon2id with 256 MiB of memory, then XChaCha20-Poly1305). Your vault recovery key, shown once,
  is the only other way in. Neither is stored anywhere. A lost recovery key can be replaced by a new
  one, but only with the password.
- **A key only leaves the vault on purpose.** Showing a secret key, copying it or saving it as a
  file asks for your vault password again, every time, and the vault locks itself after 15 minutes
  without use. A copied secret is kept out of clipboard history and cleared after 30 seconds, or
  when the app closes: it carries a random mark on the clipboard, so the app clears its own copy
  and never something you copied since (`clip.rs`). A program that was already watching the
  clipboard can still have read it. (A recovery key shown for the one and only time stays on screen until you say
  you have saved it.) That clock runs in the app's core, not in its window, which only reports clicks
  and key presses (`watch_idle` in `engine.rs`). A saved key file is plain text: from then on,
  keeping it safe is up to you.
- **A hunt doesn't keep the vault open.** When the vault locks, by itself or with "Lock vault", a
  running hunt carries on under the locked vault. The vault key and every decrypted secret are
  forgotten as in any lock. The hunt keeps a one-off key, made for that stretch, that locks its
  new finds into the vault file and opens nothing else. At your next unlock those finds are
  opened, each is checked against its address, and they join your keys (`lock_for_hunt` in
  `vault.rs`). Waiting finds are part of the tamper check: one that is cut out, moved or made
  up, or an old batch put back, shows as a changed file. The hunt only ever writes over the file
  it wrote last: if you put another vault file in its place while it runs, it leaves that file
  alone and holds its finds in memory until you unlock (and the app won't close without asking
  while it holds any). While finds wait in the file, versions before 0.4.0 refuse to open it,
  since they would drop them. One limit: until that unlock, the
  older-copy warning can't tell two saves of the same locked stretch apart, so an earlier copy of
  the file from that stretch, put back before you unlock, would drop the newest waiting finds
  without a warning.
- **What is kept outside the vault.** The app remembers a few things in its own folders on your
  PC, in plain text: the words of your hunt list, how the vault list is sorted, whether new finds
  are backed up by themselves, the graphics card effort you picked, the card's timing
  (`tune.json`: its name, driver and speeds) and the vault's save counter under the vault's random
  id (`seen.json`, for the older-copy warning). No key and no
  address is among them. The hunt list shows which words you looked for, which says
  nothing about your keys, but your finds start or end with those words, so it is a hint about which
  addresses may be yours.
- **DLLs come from Windows only.** Windows normally looks for a DLL next to the exe first, so one
  planted beside the portable exe would run inside the app. The exe is linked to take the DLLs it
  names from System32 only, and tells Windows the same for anything loaded later. It also drops
  the environment variables that could point the OpenCL loader at another DLL, or WebView2 at
  another browser, another data folder or extra switches (the list is `IGNORED` in `single.rs`;
  see also `build.rs`). Registry policies set on the PC still apply: those are the PC owner's.
- **Changing a password does not re-lock what is already locked.** (The vault password is changed
  with the vault recovery key, from the lock screen.) The vault's keys are locked
  with one vault key, and your password (and your recovery key) each wrap that vault key. A new
  password wraps the same vault key again. So if someone had your old password and a copy of
  the vault file from then, the new password does not shut them out of later copies of the
  file. The same goes for VanityCloud. If a password may have leaked together with the file or
  the account, make a new vault or a new account and move your funds to fresh keys. What the
  app does catch: an old password's wrap put back into the file shows as a changed file.
- **A recovery key can be replaced.** If one is lost or seen by someone else, the Vault and the
  Backup tab each make a new one, for the password that goes with it (`renew_recovery` in `vault.rs`
  and `backup.rs`). The old one stops working on the vault file and the account as they are from
  then on, with the same limit as above: a copy of the vault file from before still opens with it, so keep it
  if you may need such a copy. If you
  open the same vault file on more than one PC through a sync tool, close it on the others first:
  a save from one that has not seen the change could bring the old recovery key back.
- **The graphics driver sees the keys it makes.** The card and its driver handle every key of a
  batch, the one that matches included. That is true of any tool that hunts on a graphics card.
  The app wipes the batch's key and the matches from the card after each batch.
- **Destroying a key takes the password too.** Deleting a key from the vault, or removing one
  from VanityCloud, asks for your vault password, checked in the core. An open vault alone is not
  enough.
- **One copy at a time.** Two running copies would each hold their own copy of the vault and
  overwrite each other's finds, so a second one says "VanityVault is already open" and closes
  (`single.rs`).
- **A swapped vault file is noticed.** Every save seals a counter and a fingerprint of the key list
  into the vault file, and the PC remembers the last counter in another folder. If a key is cut out
  of the file, or an older copy of the file comes back, the app says so when you open it. It warns
  and lets you decide; it can't stop someone who controls the PC.
- **A file in the way is moved, not overwritten.** If another vault file turns up in place of the
  open one, the app renames it to `vault.replaced-<time>.json` in the same folder when it saves,
  locks or closes, and writes its own. If you have lost both the password and the recovery key, "Lost both? Start a new vault"
  renames the old file to `vault.set-aside-<time>.json`. Neither is ever deleted, except by you.
- **One damaged key doesn't lock up the rest.** VanityVault warns you about unreadable entries
  and opens the ones it can read. After you accept the warning, it keeps the unreadable entries
  separately in the vault file. Keep an untouched copy before opening a damaged vault in an older
  version. Older versions can drop those entries when saving. Unreadable finds that were still
  waiting for an unlock are discarded with a warning.
- **Locking the vault signs the backup out.** New finds stay on this PC until you sign in again.
  Automatic backup includes older missing keys. If you remove a cloud copy here, that key stays
  local until you back it up by hand or forget, delete or change the linked account. This applies
  to each approved batch. Canceling a later batch leaves the earlier ones in place. If a reply
  goes missing, check the Vault for the current backup list before deleting a local copy.
- **An online backup nobody else can read.** VanityCloud, the optional free backup, has its own
  VanityCloud password and VanityCloud recovery key. Each key is locked on your PC before it is
  uploaded, so the server only ever gets locked boxes and a sign-in proof, which signs in to the account but cannot open a key. The app
  checks every box it gets back before trusting it.
- **The backup is as strong as its password.** The server keeps what it needs to check a sign-in,
  so whoever holds the server's data could try passwords against it, each try costing the full
  password step (Argon2id, 256 MiB). A long, unique VanityCloud password makes that hopeless; a
  weak one does not. New and replacement passwords for both the vault and VanityCloud must score
  4 out of 4 on the `zxcvbn` strength estimate. Your existing 0.4.0 password still works.
  The app refuses a server that asks for a cheaper password step than its own (`MIN_KDF` in `backup.rs`).
- **What the server does see.** Your username, how many boxes you have and when they were stored,
  when you last signed in, and, as any server does, the address you connect from. To slow down
  password guessing it counts tries per network under a keyed hash, and clears those counts within
  two days of the last try. (The key to that hash is in the same database, so someone who took all
  of it could work out which addresses had tried lately.) An account holds up to 1,000 keys, and one that nobody signs in to for 24 months is
  deleted with everything in it.
- **You see everything that's sent.** Before the app sends anything with your data in it, it shows
  you the exact message, byte for byte, and waits for you to click Send. Two requests carry no
  data, only your session pass, and are not shown: fetching your locked boxes and signing out.
  You can also tick "stop showing these" for the backup, until the vault locks; sharing a card's
  speed is always shown. The website shows a real account exactly as the server stores it.
- **The app goes online for two things, both only if you choose them.** VanityCloud, the backup,
  and sharing your graphics card's speed (below). There is no updater and no telemetry. The
  released app always talks to `api.vanityvault.no`: no setting or environment variable can point
  it at another server (a debug build you make yourself reads `VANITYVAULT_API`, for development).
  That is the app's own code. The window is drawn by Microsoft's WebView2 Runtime, a separate
  program from Microsoft that may make connections of its own, as it does for every app that uses
  it; the app gives it no page to load but its own. The About screen has two links, to this
  website and to the maker on X: the app hands those two fixed addresses to your browser and
  loads nothing itself (`open_page` in `main.rs`).

## The graphics card tunes itself

When the GPU is ready, choose its **effort** under its name in the Engine sidebar. You can switch
while hunting. The change applies between batches, and the app remembers your choice on this PC.

- **Normal** is the default, for using the PC while hunting. It aims for batches of 40–60 ms.
- **Maximum** ramps up to 24,772,608 candidates per batch on fast cards. It uses smaller batches
  on slower or busy cards. It may use more power, and Stop and new finds wait for the current
  batch to finish. It checks the first and last address digits before formatting the rest,
  skipping only addresses that cannot match the main pattern or either end of a list word.

The app adjusts to the card and its current load. Both settings use the same key generation
and verification. Neither changes the card's clocks, voltage or power limits.
If you switch during a timing comparison, the app starts the measurements again for both builds.
Keep VanityVault in focus while it measures the GPU during the first hunt or a retune.
If you switch windows, the hunt continues. Timing starts over when you return, even if the
switch happened entirely within a single GPU batch. After two minutes of timing without a result,
the app stops waiting for focus and finishes in the background, so a hunt you start and leave alone
still gets the faster build. The two builds take turns, in an order that a load with a steady beat
does not line up with, so other work slows both about equally. On a card whose load keeps changing,
the batch size never settles by itself: after 30 seconds of waiting for that, the app takes a middle
size and holds it for both builds (`Attention` and `Pace` in `gpu.rs`).

Which build of the key program is fastest depends on the card. NVIDIA's compiler can be held to 128
registers a thread: measured, that is 26% faster on an RTX 2060 SUPER and 4% on an RTX 5080. So the
app doesn't guess. On an NVIDIA card it hasn't met, it builds that second version in the background from
the moment the card is ready, proves it against the processor the same way as the first, lets the two take turns on real
batches for about 20 seconds and keeps the faster. The answer is remembered per card, driver and
app version in `tune.json` next to the vault file, and a new driver or card is timed again by
itself. Both builds are the same source, `kernel/grind.cl`; only the compiler option differs.

- **A second copy of the app does the compiling.** While a graphics driver compiles a program it
  has never seen, it holds up every other call in that process, which would stall the hunt for a
  minute or two. So the app starts a copy of itself with `--build-second`. That copy compiles the
  build, which leaves it in the driver's cache, and exits. It opens no window, no vault and no
  connection (`build_second` in `gpu.rs`, called first thing in `main.rs`).
- **The Engine window** (the arrow on the Engine card) shows the processor, the card, its driver,
  both speeds and which build is in use, and can have the card timed again.
- **Benchmark GPU** in the Engine window runs a separate test when tuning is complete and no hunt
  is active. Version 1 uses the selected GPU build on Maximum, an exact prefix and suffix of ten
  lowercase z characters each and no hunt list. It warms up for five seconds, then counts complete
  batches for at least 15 seconds and divides by actual elapsed time. Switching windows or
  cancelling discards the run. No keys are saved. Your effort setting and hunt records stay intact.
- **Sharing is optional.** The last benchmark is displayed separately from tuning and hunt speeds.
  Only a fresh result can be shared. The Send window shows the exact payload before approval.
  It contains the card, driver, app version, GPU build, benchmark version, measured keys per
  second and a random number made for that one run. No account is required. If the server's answer
  gets lost, the app says the score may have been shared, and sending it again is safe: the random
  number lets the server store one run once. The existing `speed` endpoint stores versioned
  submissions in `speed_benchmarks`. Older clients continue to write to `speeds`. Apply migrations
  `0005_speed_benchmarks.sql` and `0006_benchmark_runs.sql` before deploying the updated Worker.
  Publish results by benchmark version, keeping legacy hunt speeds separate.

- **When the driver fails in the middle of a hunt,** the hunt carries on with the processor while the
  app sets the card up again, with the same checks as at startup, and then moves back. After five
  failures within an hour, or one report that isn't true, it leaves the card alone until the next
  start (`on_card` in `engine.rs`). A benchmark that meets such a failure ends without a result, and
  the card is treated the same way (`retire`).
- **A running hunt keeps the PC from going to sleep.** The screen can still turn off.

## Start from a clean PC

VanityVault is only as safe as the PC it runs on. If that PC already has malware on it, or someone
else has had admin access to it, no vault can protect your keys: a program that runs as you can read
what you type and what is in memory. The app can't see that, and it can't fix it.

- **For a fun address with little in it,** your everyday PC is fine if you keep it clean.
- **For larger amounts, use a PC you know is clean.** A spare laptop with a fresh Windows install is
  best. The hunt needs no network, so that PC can stay offline the whole time.
- **A key file you save is plain text.** Once it is outside the vault, keeping it safe is up to you.

## Check that the app matches this code

Nothing in a release is built on the maker's PC. GitHub builds every part from the tagged commit
with [`.github/workflows/build.yml`](.github/workflows/build.yml) and attests it: a signed
statement, kept by GitHub, that these exact bytes came from that commit. The maker's PC only adds
the code signatures.

Each release carries every file as GitHub built it, next to the signed one you download:

| As GitHub built it | Signed |
|---|---|
| `VanityVault_<version>_x64-setup_unsigned.exe` | `VanityVault_<version>_x64-setup.exe`, the installer |
| `VanityVault_<version>_unsigned.exe` | `VanityVault_<version>_portable.exe`, also the `VanityVault.exe` the installer installs |
| `VanityVault_<version>_uninstall_unsigned.exe` | the `uninstall.exe` the installer installs |

You can check a download before you run anything. First, that GitHub built the unsigned file from
this code, with the [GitHub CLI](https://cli.github.com):

```sh
gh attestation verify VanityVault_0.4.3_x64-setup_unsigned.exe --repo tedkj/vanityvault \
  --signer-workflow tedkj/vanityvault/.github/workflows/build.yml --source-ref refs/tags/v0.4.3
```

Then, that the signed file is that same file with only a signature added. Windows can show that:
the hash below covers everything in a program that a signature vouches for (all of it except
the signature, the header's checksum and the header entry that points to the signature), so the two lines must print the same. Run it in Windows PowerShell (the blue one that comes with Windows): the newer
PowerShell 7 doesn't have this command.

```powershell
(Get-AppLockerFileInformation .\VanityVault_0.4.3_x64-setup_unsigned.exe).Hash
(Get-AppLockerFileInformation .\VanityVault_0.4.3_x64-setup.exe).Hash
```

The same two steps work for the portable exe (against `VanityVault_0.4.3_unsigned.exe`), and
after installing, for `VanityVault.exe` and `uninstall.exe` in
`%LOCALAPPDATA%\Programs\VanityVault`.

The installer is built in a second run of the same workflow, around the signed exe and the signed
uninstaller. Before it packs them, that run checks each one itself: that it is a file the first
run attested for this tag, plus a signature by the release certificate.

A release can't be changed after the fact. Releases are immutable: once one is
published, GitHub lets nobody replace its files or move its tag, the maker included. A rule on
the repository also stops release tags (`v*`) from being moved or deleted (a repository's owner
could switch such a rule off again; the immutable release is the stronger of the two). To pin a
check to the exact commit as well, add `--source-digest <commit>` to the command above: each
release page names its commit. The build is not bit-for-bit reproducible, so
"GitHub built this" rests on GitHub's attestation, not on rebuilding it yourself.

## What's in this repository

| Folder | What it is |
|--------|-----------|
| `app/` | The desktop app: a Rust core (`src-tauri/`) and a Svelte interface (`src/`), built with Tauri 2. |
| `app/src-tauri/kernel/` | The program the graphics card runs. `gen/make.py` rebuilds it from scratch, so you can check it comes out byte for byte the same. |
| `api/` | The VanityCloud server: a Cloudflare Worker with a D1 database. It stores locked data only. |
| `.github/workflows/` | The builds GitHub runs and attests for every release (`build.yml`), and the tests it runs on every push (`test.yml`). |

## Building it yourself

You need Windows, Node.js 24 and a Rust toolchain (GitHub builds with Node 24.13.0 and Rust 1.99.1).

```sh
cd app
npm ci
npm run build
cd src-tauri
cargo build --release --locked --features tauri/custom-protocol
```

The app ends up at `app/src-tauri/target/release/vanityvault.exe`. To build the installer too, run
`app\installer\build.ps1`, which also needs NSIS 3.13. Your own build isn't signed; that's expected.

After a new graphics driver, the app spends 2 to 4 minutes preparing the card when it starts. A
hunt started meanwhile runs on the processor and switches by itself, and later starts are instant.

### Tests

The Rust tests sit next to the code they check in `app/src-tauri/src`. The interface tests
use simulated replies to check how the Backup and Vault screens handle delayed operations.

```sh
cd app
npm ci
node --test "test/*.test.mjs"
npm run check
npm run build
cd src-tauri
cargo test --release --locked
# These need a graphics card with nothing else to do. One at a time: they measure it.
cargo test --release --locked gpu::tests::card_ -- --ignored --nocapture --test-threads=1
cd ../../api
npm ci
node test/run.mjs
```

The Rust tests use disposable vaults in `target/` and a separate Windows clipboard.
The server checks use a local database under `api/.wrangler/`. GitHub runs the interface,
ordinary Rust and server checks on pushes to `main` and on pull requests. The release workflow
requires a successful test run for the same commit. The graphics card checks run separately
on a real card before release.

## License

[AGPL-3.0](LICENSE). Use it, change it, share it. If you hand out a changed version, or run one as
a service for other people, you share your changes under the same license.

Made in Norway by Ted K. Johansen.
