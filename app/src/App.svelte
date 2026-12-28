<script lang="ts">
  import Hunt from './screens/Hunt.svelte';
  import Vault from './screens/Vault.svelte';
  import Backup from './screens/Backup.svelte';
  import AboutScreen from './screens/About.svelte';
  import Faq from './screens/Faq.svelte';
  import Gate from './screens/Gate.svelte';
  import NetAsk from './lib/NetAsk.svelte';
  import EngineSheet from './lib/EngineSheet.svelte';
  import MoreBelow from './lib/MoreBelow.svelte';
  import { cardModel } from './lib/format';
  import { engine, win, type About, type Entry, type EngineDetails, type Status } from './lib/engine';
  import { prefs, type GpuProfile } from './lib/prefs';
  import Logo from './lib/Logo.svelte';
  import SaveKey from './lib/SaveKey.svelte';
  import { trap } from './lib/focus';
  import { keepListed, cloud, newKey, sync, load, reset, backupSession } from './lib/cloud.svelte';
  import { live, starting, confirmed, over } from './lib/live.svelte';

  type Tab = 'hunt' | 'vault' | 'backup' | 'faq' | 'about';
  let tab = $state<Tab>('hunt');
  let status = $state<Status | null>(null);
  let entries = $state<Entry[]>([]);
  // Whether `entries` is what the vault holds now: not while it is being read again, nor under a lock.
  let listRead = $state(false);
  let about = $state<About>({ threads: 0, cpu: '', card: { state: 'starting', name: '', note: '', tuning: false, driver: '', vendor: '', changed: '', build: '' } });
  // The Engine window, and whether the question about sharing the card's speed is still open.
  let engineOpen = $state(false);
  let focused = $state(document.hasFocus());
  const MAKER = { nvidia: 'NVIDIA', amd: 'AMD', intel: 'Intel', '': '' } as const;
  let gpuProfile = $state<GpuProfile>('desktop');
  let profileError = $state(false);
  let profileWrites = Promise.resolve();
  let profileEpoch = 0;
  // Apply clicks in order, including the startup preference. A late reply after
  // Delete everything must never put the old choice back into local storage.
  function setGpuProfile(next: GpuProfile, remember = true) {
    const epoch = profileEpoch;
    profileWrites = profileWrites.then(async () => {
      if (epoch !== profileEpoch) return;
      try {
        await engine.engineSetProfile(next);
        if (epoch !== profileEpoch) return;
        gpuProfile = next;
        if (remember) prefs.gpuProfile = next;
        profileError = false;
      } catch {
        if (epoch === profileEpoch) profileError = true;
      }
    });
  }
  // The areas the screens are shown in, for the scroll arrow.
  let mainEl = $state<HTMLElement>();
  let gateEl = $state<HTMLElement>();
  let details = $state<EngineDetails | null>(null);
  const askShare = $derived(about.card.state === 'ready' && !about.card.tuning && !!details?.tuned && !details.tuned.redo && details.tuned.shared === '');
  $effect(() => {
    // Read again whenever the card's state or its tuning changes.
    void [about.card.state, about.card.note, about.card.tuning];
    let live = true;
    engine.engineDetails().then((d) => { if (live) details = d; });
    return () => { live = false; };
  });

  // A response to an earlier request must not repopulate the list after locking or deletion.
  let listRequest = 0;
  async function refresh() {
    listRead = false;
    const request = ++listRequest;
    const result = await engine.list();
    if (status === 'open' && request === listRequest) {
      entries = result;
      listRead = true;
    }
  }

  // New finds go to VanityCloud by themselves when the user chose that and is signed in. Bursts
  // of hunt list finds are gathered into one upload (one Send window).
  let autoTimer = 0;
  let autoRuns = false;
  function autoReady() {
    return status === 'open' && !newKey.value && cloud.signedIn && cloud.loaded && prefs.autoBackup;
  }
  function autoBackup() {
    // One is already waiting and takes these finds along. It is not put off: a hunt that finds
    // something every second would put it off for ever.
    if (autoTimer || !autoReady()) return;
    autoTimer = window.setTimeout(async () => {
      autoTimer = 0;
      // The one before is still at the Send window: look again later.
      if (!autoReady()) return;
      if (autoRuns || cloud.busy) return autoBackup();
      const current = backupSession();
      autoRuns = true;
      try {
        const uploaded = await engine.backupUploadNew();
        if (current !== backupSession()) return;
        if (uploaded) await load();
        if (current === backupSession()) cloud.autoErr = '';
      } catch (e) {
        if (current !== backupSession()) return;
        cloud.autoErr = `Could not confirm every backup. ${e} Earlier batches may already be stored.`;
        await sync().catch(() => {});
        if (current === backupSession() && cloud.signedIn) await load().catch(() => {});
      } finally {
        autoRuns = false;
      }
    }, 1500);
  }
  // The sidebar's word on the backup: how many keys on this PC have no copy in VanityCloud.
  const notBackedUp = $derived.by(() => {
    if (!cloud.signedIn || !cloud.loaded) return 0;
    const there = new Set(cloud.remote.map((e) => e.address));
    return entries.filter((e) => !there.has(e.address)).length;
  });
  const backupWord = $derived(
    !cloud.signedIn
      ? cloud.ended ? 'sign in' : 'off'
      : !cloud.loaded ? '...' : notBackedUp ? `${notBackedUp.toLocaleString('en-US')} PC only` : entries.length ? 'all in' : cloud.remote.length ? `${cloud.remote.length} online` : 'empty',
  );
  const found = () => {
    if (status === 'open') refresh().then(autoBackup);
  };
  // Every lock signs the backup out, so finds made while the vault was locked were not uploaded.
  // Signing in again catches up, if the user chose automatic backup.
  $effect(() => {
    // Wait for the listing and for the one-time recovery screen to close.
    if (autoReady()) autoBackup();
    else {
      clearTimeout(autoTimer);
      autoTimer = 0;
    }
  });

  $effect(() => {
    setGpuProfile(prefs.gpuProfile, false);
    engine.about().then((a) => (about = a));
    engine.status().then((s) => {
      status = s;
      if (s === 'open') refresh();
    });
    const offAbout = engine.onAbout((a) => (about = a));
    const offHit = engine.onHit(found);
    // Hunt list finds can arrive in bursts, so the vault list is reloaded a few times a second at most.
    let soon = 0;
    const offFind = engine.onFind(() => (soon ||= window.setTimeout(() => ((soon = 0), found()), 300)));
    const offListed = keepListed();
    return () => (offAbout(), offHit(), offFind(), offListed(), clearTimeout(soon), clearTimeout(autoTimer));
  });

  function opened() {
    status = 'open';
    lockNote = huntErr = writeErr = '';
    huntDone = false;
    sync().then(() => {
      // Every lock signs the backup out. With automatic backup on, new finds then stay on this
      // PC only: the Backup tab says "sign in", and signing in catches up.
      if (!cloud.signedIn && prefs.autoBackup && cloud.remembered) cloud.ended = cloud.remembered;
    });
    tab = 'hunt';
    refresh();
  }
  // "Delete everything" finished: the vault is gone, so back to making a new one.
  function deleted(clearSettings = true) {
    if (clearSettings) {
      profileEpoch++;
      setGpuProfile('desktop', false);
    }
    entries = [];
    listRead = false;
    reset();
    tab = 'hunt';
    status = 'none';
  }
  // The vault nobody could open was set aside: back to making a new one, saying where the old one is.
  function setAside(path: string) {
    deleted(false);
    lockNote = `Your old vault file is safe: ${path}`;
  }
  // What the lock screen should say about the lock itself: a write that failed, a hunt that was stopped.
  let lockNote = $state('');
  // Why "Lock vault" did not lock: the vault file could not be written, and locking would lose keys.
  let lockErr = $state('');
  async function lock() {
    const why = await engine.lock().then(() => '', (e) => String(e));
    // The core says whether it locked. If the vault file can't be written, it stays open so
    // that no key is lost, and says why.
    if ((await engine.status()) === 'open') {
      lockErr = why;
      return;
    }
    lockErr = '';
    engineOpen = false;
    entries = [];
    listRead = false;
    reset();
    status = 'locked';
    lockNote = why;
  }

  // The vault locks itself after 15 minutes without a click or a key press. The clock is in the
  // core (engine.rs): the window only reports activity, at most every few seconds, and is told
  // when the core has locked the vault.
  let told = 0;
  const touch = () => {
    if (Date.now() - told < 5000) return;
    told = Date.now();
    engine.touch();
  };
  $effect(() =>
    engine.onLockFailed((why) => (lockErr = why)),
  );
  // Closing was refused: keys exist only in memory, because the vault file can't be written.
  let closeErr = $state('');
  $effect(() => engine.onCloseBlocked((why) => (closeErr = why)));
  $effect(() =>
    engine.onLocked((why) => {
      lockErr = '';
      engineOpen = false;
      entries = [];
    listRead = false;
      reset();
      status = 'locked';
      lockNote = why;
    }),
  );

  // A hunt carries on when the vault locks, so the lock screen can say that one is running.
  const huntLive = $derived(live.running);
  function onStarting(id: number) {
    starting(id);
    huntDone = false;
  }
  let huntErr = $state('');
  // In the cold months a click on the card's name says what else it is good for.
  let feet = $state(false);
  let feetTimer = 0;
  function warm() {
    if (![10, 11, 0, 1, 2].includes(new Date().getMonth())) return;
    feet = true;
    clearTimeout(feetTimer);
    feetTimer = window.setTimeout(() => (feet = false), 5000);
  }
  let writeErr = $state('');
  // A hunt found what it was after while the vault was locked: the lock screen says so.
  let huntDone = $state(false);
  $effect(() => {
    let writeErrAt = 0;
    const offTick = engine.onTick((t) => {
      if (t.hunt !== live.hunt) return;
      confirmed(t.hunt);
      // Said for ten seconds after the last failed write, and not after a later one worked.
      if (t.vaultError) ((writeErr = t.vaultError), (writeErrAt = Date.now()));
      else if (writeErr && Date.now() - writeErrAt > 10_000) writeErr = '';
    });
    // A find that could not be put away is said on the lock screen too, where the hunt's own
    // screen is out of sight.
    // One that is only waiting for its next chance is said like any failed write: for a while.
    const unsaved = (h: { saved: boolean; waiting: boolean; error: string }) => {
      if (h.waiting) {
        ((writeErr = h.error), (writeErrAt = Date.now()));
        // The hunt's last find has no ticks after it to clear this.
        setTimeout(() => Date.now() - writeErrAt >= 10_000 && (writeErr = ''), 10_100);
      }
      else if (!h.saved) huntErr = h.error;
    };
    const done = ({ hunt }: { hunt: number }) => {
      if (over(hunt) && status !== 'open') huntDone = true;
    };
    const offHit = engine.onHit((h) => {
      done(h);
      unsaved(h);
    });
    // Errors concern real keys even if a newer hunt has since started.
    const offFind = engine.onFind(unsaved);
    const offEnd = engine.onEnd(done);
    const offOver = engine.onOver(over);
    return () => (offTick(), offHit(), offFind(), offEnd(), offOver());
  });
</script>

<svelte:window onpointerdown={touch} onkeydown={touch} onwheel={touch} onfocus={() => (focused = true)} onblur={() => (focused = false)} />

<div class="shell">
  <header data-tauri-drag-region>
    <Logo locked={status === 'locked'} />
    <div class="wc">
      <button aria-label="Minimize" onclick={win.minimize}><svg viewBox="0 0 10 10"><path d="M1 5h8" /></svg></button>
      <button aria-label="Maximize" onclick={win.toggleMaximize}><svg viewBox="0 0 10 10"><rect x="1.5" y="1.5" width="7" height="7" /></svg></button>
      <button aria-label="Close" class="x" onclick={win.close}><svg viewBox="0 0 10 10"><path d="M1.5 1.5l7 7M8.5 1.5l-7 7" /></svg></button>
    </div>
  </header>

  <!-- The hunt screen stays alive while the vault is locked, out of sight behind the lock screen:
       a hunt carries on then, and its screen is where the user picks it up again after unlocking. -->
  {#if status === 'open' || status === 'locked'}
    <div class="app" class:away={status !== 'open'}>
    <nav>
      <button class:on={tab === 'hunt'} onclick={() => (tab = 'hunt')}>Hunt</button>
      <button class:on={tab === 'vault'} onclick={() => (tab = 'vault')}>Vault <span>{entries.length || ''}</span></button>
      <button class:on={tab === 'backup'} onclick={() => (tab = 'backup')}>Backup <span class:ended={!!cloud.ended || notBackedUp > 0}>{backupWord}</span></button>
      <button class:on={tab === 'faq'} onclick={() => (tab = 'faq')}>FAQ</button>
      <button class:on={tab === 'about'} onclick={() => (tab = 'about')}>About</button>
      <div class="eng">
        <button class="more" aria-label="Engine details" title="Engine details" onclick={() => (engineOpen = true)}>
          {#if askShare}<i></i>{/if}<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M3 8h9M8.5 4.5 12 8l-3.5 3.5" /></svg>
        </button>
        <div class="label">Engine</div>
        {#if about.card.state === 'ready'}
          <b>GPU{#if about.card.vendor}<span class="maker"> &middot; {MAKER[about.card.vendor]}</span>{/if}</b>
          <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
          <div class="model" title={about.card.name} onclick={warm}>{cardModel(about.card.name)}</div>
          <div class="effort">Effort:</div>
          <div class="profiles" role="group" aria-label="GPU effort">
            <button
              aria-pressed={gpuProfile === 'desktop'}
              title="Shorter batches keep your PC responsive while you use it."
              onclick={() => setGpuProfile('desktop')}
            >Normal</button>
            <button
              aria-pressed={gpuProfile === 'maximum'}
              title="Larger batches can hunt faster, use more power and take longer to stop."
              onclick={() => setGpuProfile('maximum')}
            >Maximum</button>
          </div>
          {#if profileError}<div class="profile-error" role="alert">Couldn’t change the GPU effort. Try again.</div>{/if}
          {#if about.card.tuning}
            <div class="timing" role="status">
              {#if huntLive && about.card.measuring}
                {#if about.card.background}
                  <strong>Measuring GPU speed</strong>
                  This carries on in the background. You can use other windows.
                {:else if focused}
                  <strong>Measuring GPU speed</strong>
                  Keep this window in focus. Pause other GPU work.
                {:else}
                  <strong>Timing paused</strong>
                  Come back to restart it, or leave it: within two minutes it carries on in the background. Your hunt continues.
                {/if}
              {:else}
                Keep this window in focus when GPU timing starts.
              {/if}
            </div>
          {/if}
          {#if feet}<div class="soon">{huntLive ? "Currently also heating someone's feet. \u{1F9B6}" : "Idle, and someone's feet are getting cold. \u{1F9B6}"}</div>{/if}
        {:else}
          <b>CPU</b>
          {#if about.threads}<div>{about.threads} threads on this PC</div>{/if}
          {#if about.card.state === 'starting'}
            <div class="busy-pulse shaders">Compiling shaders</div>
            <div class="soon">
              One-time setup for your GPU, about 2&ndash;4 minutes. You can hunt right away: it starts on the CPU and moves to the GPU
              by itself when the shaders are done.
            </div>
          {:else if about.card.state === 'restarting'}
            <div class="busy-pulse shaders">Restarting the GPU</div>
            <div class="soon">Its driver stopped answering. Hunts run on the CPU meanwhile and move back by themselves.</div>
          {:else if about.card.fault}
            <div class="soon">
              {about.card.fault === 'wrong' ? 'Your GPU gave a wrong answer, so it is out of use.' : "Your GPU's driver kept failing, so it is out of use."}
              Hunts run on the CPU until you restart VanityVault.
            </div>
          {:else}
            <div class="soon">No usable GPU found, so hunts run on the CPU.</div>
          {/if}
        {/if}
      </div>
      <button class="lock" onclick={lock}>Lock vault</button>
      {#if lockErr}<div class="lockerr">{lockErr}</div>{/if}
    </nav>

    <main bind:this={mainEl}>
      <div class="pane" class:show={tab === 'hunt'}><Hunt {about} {entries} {listRead} {onStarting} onStarted={confirmed} onOpenVault={() => (tab = 'vault')} /></div>
      {#if status === 'open'}
        {#if tab === 'vault'}<div class="pane show"><Vault {entries} onHunt={() => (tab = 'hunt')} onBackup={() => (tab = 'backup')} onChanged={refresh} onDeleted={deleted} /></div>{/if}
        {#if tab === 'backup'}<div class="pane show"><Backup {entries} onOpenVault={() => (tab = 'vault')} onAuto={autoBackup} /></div>{/if}
        {#if tab === 'faq'}<div class="pane show"><Faq /></div>{/if}
        {#if tab === 'about'}<div class="pane show"><AboutScreen /></div>{/if}
      {/if}
      <MoreBelow host={mainEl} />
    </main>
    </div>
  {/if}
  {#if status && status !== 'open'}
    <main class="full" bind:this={gateEl}>
      {#key status}<Gate {status} hunting={huntLive} finished={huntDone} note={lockNote || huntErr || writeErr} onAside={setAside} onOpen={opened} onStopHunt={() => engine.stop()} />{/key}
      <MoreBelow host={gateEl} />
    </main>
  {/if}
  {#if engineOpen}<EngineSheet {gpuProfile} {huntLive} card={about.card} onClose={() => (engineOpen = false)} onChanged={() => engine.engineDetails().then((d) => (details = d))} />{/if}
{#if newKey.value}<SaveKey />{/if}
{#if closeErr}
  <div class="veil closing">
    <div class="sheet" role="alertdialog" aria-modal="true" use:trap aria-labelledby="closing-t">
      <h2 id="closing-t">VanityVault did not close</h2>
      {#if closeErr === 'key'}
        <p>Your recovery key is still being made or on screen, and it is shown this one time only. Save it first, tick the box and press Continue. If you close now, you can make a new one later with your password.</p>
      {:else}
        <p>Closing now would lose keys that are not in the vault file yet.</p>
        <p class="why">{closeErr}</p>
      {/if}
      <div class="row">
        <button class="btn pri" onclick={() => (closeErr = '')}>Stay</button>
        <button class="btn danger" onclick={() => engine.closeAnyway(closeErr)}>Close anyway and lose {closeErr === 'key' ? 'it' : 'them'}</button>
      </div>
    </div>
  </div>
{/if}
<NetAsk />
</div>

<style>
  .shell {
    height: 100%;
    display: grid;
    grid-template: 44px 1fr / 204px 1fr;
    border: 1px solid var(--line);
  }
  header {
    grid-column: 1 / -1;
    display: flex;
    align-items: center;
    justify-content: space-between;
    border-bottom: 1px solid var(--line);
    padding-left: 16px;
  }
  .wc {
    display: flex;
    height: 100%;
  }
  .wc button {
    width: 46px;
    height: 100%;
    display: grid;
    place-items: center;
    transition: background 0.15s;
  }
  .wc svg {
    width: 10px;
    height: 10px;
    fill: none;
    stroke: var(--mute);
    stroke-width: 1;
  }
  .wc button:hover {
    background: rgba(255, 255, 255, 0.07);
  }
  .wc button.x:hover {
    background: #c42b1c;
  }
  .wc button:hover svg {
    stroke: var(--text);
  }
  nav {
    border-right: 1px solid var(--line);
    padding: 14px 10px;
    display: flex;
    flex-direction: column;
    gap: 3px;
  }
  nav button {
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 9px 12px;
    border-radius: 10px;
    color: var(--mute);
    font-size: 14px;
    text-align: left;
    transition:
      background 0.2s,
      color 0.2s;
  }
  nav button:hover {
    color: var(--text);
  }
  nav button.on {
    background: rgba(255, 255, 255, 0.055);
    color: var(--text);
  }
  nav button span {
    font-family: var(--mono);
    font-size: 11px;
    color: var(--dim);
  }
  nav button span.ended {
    color: #f5b83d;
  }
  .eng {
    margin-top: auto;
    padding: 12px;
    border: 1px solid var(--line);
    border-radius: 12px;
    font-size: 12px;
    color: var(--mute);
    line-height: 1.7;
    position: relative;
  }
  nav .eng button.more {
    position: absolute;
    top: 7px;
    right: 7px;
    width: 26px;
    height: 26px;
    padding: 0;
    display: grid;
    place-items: center;
    place-content: center;
    border: 1px solid var(--line);
    border-radius: 8px;
    color: var(--mute);
  }
  nav .eng button.more:hover {
    color: var(--text);
    border-color: var(--line2);
  }
  .eng .more svg {
    width: 13px;
    height: 13px;
    fill: none;
    stroke: currentColor;
    stroke-width: 1.6;
    stroke-linecap: round;
    stroke-linejoin: round;
  }
  /* A question is waiting in the Engine window. */
  .eng .more i {
    position: absolute;
    top: -3px;
    right: -3px;
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: var(--cyan);
    box-shadow: 0 0 8px var(--cyan);
  }
  .eng b {
    display: block;
    color: var(--text);
    font-weight: 500;
    font-size: 13px;
    margin-top: 2px;
  }
  .eng .maker {
    color: var(--mute);
    font-weight: 400;
  }
  /* One line, whatever the card calls itself: the full name is in the tooltip and the Engine window. */
  .eng .model {
    overflow: hidden;
    white-space: nowrap;
    text-overflow: ellipsis;
  }
  .effort {
    margin-top: 10px;
  }
  .profiles {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 2px;
    margin-top: 5px;
    padding: 3px;
    border: 1px solid var(--line);
    border-radius: 9px;
    background: var(--ink2);
  }
  .profiles button {
    justify-content: center;
    padding: 6px 0;
    border-radius: 6px;
    font-size: 12px;
    font-weight: 500;
    line-height: 1.35;
  }
  .profiles button:hover {
    background: var(--ink3);
  }
  .profiles button[aria-pressed='true'] {
    background: rgba(25, 211, 243, 0.12);
    color: var(--cyan);
  }
  .profiles button:last-child[aria-pressed='true'] {
    background: rgba(20, 241, 149, 0.12);
    color: var(--green);
  }
  .profiles button:focus-visible {
    outline: 2px solid var(--text);
    outline-offset: 1px;
  }
  .profile-error {
    color: var(--red);
    margin-top: 6px;
    line-height: 1.4;
  }
  .timing {
    margin-top: 10px;
    padding-top: 9px;
    border-top: 1px solid var(--line);
    line-height: 1.45;
    color: var(--text);
  }
  .timing strong {
    display: block;
    margin-bottom: 3px;
    color: #f5c467;
    font-weight: 550;
  }
  .eng .soon {
    color: var(--dim);
    line-height: 1.5;
  }
  .eng .shaders {
    margin-top: 8px;
    font-family: var(--mono);
    font-size: 12.5px;
    letter-spacing: 0.1em;
    text-transform: uppercase;
  }
  nav button.lock {
    margin-top: 8px;
    justify-content: center;
    border: 1px solid var(--line);
    font-size: 13px;
  }
  main {
    position: relative;
    min-width: 0;
    min-height: 0;
  }
  main.full {
    grid-column: 1 / -1;
  }
  .closing {
    position: fixed;
    inset: 44px 0 0;
    z-index: 110;
    display: grid;
    place-items: center;
    background: rgba(0, 0, 0, 0.6);
  }
  .closing .sheet {
    width: min(520px, 90vw);
    padding: 24px;
    border: 1px solid var(--line2);
    border-radius: 14px;
    background: var(--ink2);
  }
  .closing h2 {
    font-size: 18px;
    margin-bottom: 8px;
  }
  .closing p {
    color: var(--mute);
    font-size: 14px;
    margin-bottom: 8px;
  }
  .closing .why {
    color: var(--red);
  }
  .closing .row {
    display: flex;
    gap: 10px;
    margin-top: 16px;
  }
  .lockerr {
    margin-top: 8px;
    font-size: 12px;
    line-height: 1.4;
    color: var(--red);
  }
  /* The sidebar and the screens take their places in the shell's grid, or none at all while locked. */
  .app {
    display: contents;
  }
  .app.away {
    display: none;
  }
  .pane {
    position: absolute;
    inset: 0;
    display: none;
  }
  .pane.show {
    display: block;
  }
</style>
