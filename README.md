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
Get-FileHash .\VanityVault_0.3.6_x64-setup.exe
Get-AuthenticodeSignature .\VanityVault_0.3.6_x64-setup.exe | Format-List
```

## How your keys stay safe

- **Made on your PC, from strong randomness.** Every key comes fresh from Windows' secure random
  source, and no key says anything about another: someone who learns one of your secret keys learns
  nothing about the rest. The app never connects to Solana, never signs anything and never holds
  funds. Hunting works offline.
- **Every find is checked twice.** The graphics card finds a match, then separate code on the
  processor (the audited `ed25519-dalek` library) rebuilds the address from the key before it is
  kept. At startup the app also checks 1,024 keys from the card against the processor, and won't use
  a card that disagrees.
- **Locked in a vault.** The vault is one encrypted file on your PC, opened with your vault password
  (Argon2id with 256 MiB of memory, then XChaCha20-Poly1305). Your vault recovery key, shown once,
  is the only other way in. Neither is stored anywhere.
- **A key only leaves the vault on purpose.** Showing a secret key, copying it or saving it as a
  file asks for your vault password again, every time, and the vault locks itself after 15 minutes
  without use. That clock runs in the app's core, not in its window, which only reports clicks
  and key presses (`watch_idle` in `engine.rs`). A saved key file is plain text: from then on,
  keeping it safe is up to you.
- **One copy at a time.** Two running copies would each hold their own copy of the vault and
  overwrite each other's finds, so a second one says "VanityVault is already open" and closes
  (`single.rs`).
- **A swapped vault file is noticed.** Every save seals a counter and a fingerprint of the key list
  into the vault file, and the PC remembers the last counter in another folder. If a key is cut out
  of the file, or an older copy of the file comes back, the app says so when you open it. It warns
  and lets you decide; it can't stop someone who controls the PC.
- **An online backup nobody else can read.** VanityCloud, the optional free backup, has its own
  VanityCloud password and VanityCloud recovery key. Each key is locked on your PC before it is
  uploaded, so the server only ever gets locked boxes and a sign-in proof that opens nothing. The app
  checks every box it gets back before trusting it.
- **You see everything that's sent.** Before the app sends anything with your data in it, it shows
  you the exact message, byte for byte, and waits for you to click Send. The website shows a real
  account exactly as the server stores it.
- **The app goes online for two things, both only if you choose them.** VanityCloud, the backup,
  and sharing your graphics card's speed (below). There is no updater and no telemetry. The
  released app always talks to `api.vanityvault.no`: no setting or environment variable can point
  it at another server (a debug build you make yourself reads `VANITYVAULT_API`, for development).

## The graphics card tunes itself

Which build of the key program is fastest depends on the card. NVIDIA's compiler can be held to 128
registers a thread: measured, that is 26% faster on an RTX 2060 SUPER and 4% on an RTX 5080. So the
app doesn't guess. On a card it hasn't met, it builds that second version while the first hunt
runs, proves it against the processor the same way as the first, lets the two take turns on real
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
- **Sharing the card's speed is a question, asked once.** If you say yes, the app sends the card's
  name, its driver version, the app version, which build won and the measured speeds, so the website
  can show honest expected speeds. No account, nothing about you, your vault or your keys, and the
  server doesn't store the sender's address. Like every request, you see the exact message before
  it goes. The server side is the `speed` call in `api/src/index.ts`.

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
the code signatures. (From 0.3.0 that held for the app exe; from 0.3.6 it holds for the
uninstaller and the installer too.)

Each release carries every file as GitHub built it, next to the signed one you download:

| As GitHub built it | Signed |
|---|---|
| `VanityVault_<version>_x64-setup_unsigned.exe` | `VanityVault_<version>_x64-setup.exe`, the installer |
| `VanityVault_<version>_unsigned.exe` | `VanityVault_<version>_portable.exe`, also the `VanityVault.exe` the installer installs |
| `VanityVault_<version>_uninstall_unsigned.exe` | the `uninstall.exe` the installer installs |

You can check a download before you run anything. First, that GitHub built the unsigned file from
this code, with the [GitHub CLI](https://cli.github.com):

```sh
gh attestation verify VanityVault_0.3.6_x64-setup_unsigned.exe --repo tedkj/vanityvault \
  --signer-workflow tedkj/vanityvault/.github/workflows/build.yml --source-ref refs/tags/v0.3.6
```

Then, that the signed file is that same file with only a signature added. Windows can show that:
the hash below covers every byte of a program except its signature, so the two lines must print
the same.

```powershell
(Get-AppLockerFileInformation .\VanityVault_0.3.6_x64-setup_unsigned.exe).Hash
(Get-AppLockerFileInformation .\VanityVault_0.3.6_x64-setup.exe).Hash
```

The same two steps work for the portable exe (against `VanityVault_0.3.6_unsigned.exe`), and
after installing, for `VanityVault.exe` and `uninstall.exe` in
`%LOCALAPPDATA%\Programs\VanityVault`.

The installer is built in a second run of the same workflow, around the signed exe and the signed
uninstaller. Before it packs them, that run checks each one itself: that it is a file the first
run attested for this tag, plus a signature by the release certificate.

## What's in this repository

| Folder | What it is |
|--------|-----------|
| `app/` | The desktop app: a Rust core (`src-tauri/`) and a Svelte interface (`src/`), built with Tauri 2. |
| `app/src-tauri/kernel/` | The program the graphics card runs. `gen/make.py` rebuilds it from scratch, so you can check it comes out byte for byte the same. |
| `api/` | The VanityCloud server: a Cloudflare Worker with a D1 database. It stores locked data only. |
| `.github/workflows/` | The builds GitHub runs and attests for every release (`build.yml`), and the tests it runs on every push (`test.yml`). |

## Building it yourself

You need Windows, Node.js 22 or newer and a Rust toolchain.

```sh
cd app
npm ci
npm run build
cd src-tauri
cargo build --release --locked --features tauri/custom-protocol
```

The app ends up at `app/src-tauri/target/release/vanityvault.exe`. To build the installer too, run
`app\installer\build.ps1`, which also needs NSIS 3.13. Your own build isn't signed; that's expected.

The first hunt after a new graphics driver spends 2 to 4 minutes preparing the card. It hunts on the
processor meanwhile and switches by itself, and later starts are instant.

### Tests

The tests sit next to the code they check, at the bottom of each file in `app/src-tauri/src`.

```sh
cd app/src-tauri
cargo test --release                  # the vault, the backup, patterns and hunt lists
cargo test --release -- --ignored     # the checks that need a graphics card
cd ../../api
node test/run.mjs                     # the server, against a throwaway database on your PC
```

The tests write only inside `target/` and never open a real vault. GitHub runs the first and the
last of these on every push; its machines have no graphics card, so the card checks are run on a
real one before each release.

## License

[AGPL-3.0](LICENSE). Use it, change it, share it. If you hand out a changed version, or run one as
a service for other people, you share your changes under the same license.

Made in Norway by Ted K. Johansen.
