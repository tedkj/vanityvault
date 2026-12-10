<script lang="ts">
  import Hunt from './screens/Hunt.svelte';
  import Vault from './screens/Vault.svelte';
  import Backup from './screens/Backup.svelte';
  import AboutScreen from './screens/About.svelte';
  import Faq from './screens/Faq.svelte';
  import Gate from './screens/Gate.svelte';
  import NetAsk from './lib/NetAsk.svelte';
  import EngineSheet from './lib/EngineSheet.svelte';
  import { engine, win, type About, type Entry, type EngineDetails, type Status } from './lib/engine';
  import { prefs } from './lib/prefs';
  import { cloud, sync, load, reset } from './lib/cloud.svelte';

  type Tab = 'hunt' | 'vault' | 'backup' | 'faq' | 'about';
  let tab = $state<Tab>('hunt');
  let status = $state<Status | null>(null);
  let entries = $state<Entry[]>([]);
  let about = $state<About>({ threads: 0, cpu: '', card: { state: 'starting', name: '', note: '', tuning: false, driver: '', vendor: '', changed: '' } });
  // The Engine window, and whether the question about sharing the card's speed is still open.
  let engineOpen = $state(false);
  let details = $state<EngineDetails | null>(null);
  const askShare = $derived(!!details?.tuned && details.tuned.stock_rate > 0 && details.tuned.best_rate > 0 && details.tuned.shared === '' && !about.card.tuning);
  $effect(() => {
    // Read again whenever the card's state or its tuning changes.
    void [about.card.state, about.card.note, about.card.tuning];
    const read = () => engine.engineDetails().then((d) => (details = d));
    read();
    // The card's best 30-second speed arrives a while after the tuning, with no event of its own.
    const again = setInterval(read, 20_000);
    return () => clearInterval(again);
  });

  const refresh = () => engine.list().then((e) => (entries = e));

  // New finds go to VanityCloud by themselves when the user chose that and is signed in. Bursts
  // of hunt list finds are gathered into one upload (one Send window).
  let autoTimer = 0;
  function autoBackup() {
    if (!cloud.signedIn || !prefs.autoBackup) return;
    clearTimeout(autoTimer);
    autoTimer = window.setTimeout(async () => {
      try {
        if (await engine.backupUploadNew()) await load();
        cloud.autoErr = '';
      } catch (e) {
        cloud.autoErr = `New finds were not backed up: ${e}`;
        // A "Don't send" halfway through still stored the batches before it.
        await sync().catch(() => {});
        if (cloud.signedIn) await load().catch(() => {});
      }
    }, 1500);
  }
  const found = () => refresh().then(autoBackup);

  $effect(() => {
    engine.about().then((a) => (about = a));
    engine.status().then((s) => {
      status = s;
      if (s === 'open') refresh();
    });
    const offAbout = engine.onAbout((a) => (about = a));
    const offHit = engine.onHit(found);
    // Hunt list finds can arrive in bursts, so the vault list is reloaded once they settle.
    let soon = 0;
    const offFind = engine.onFind(() => (clearTimeout(soon), (soon = window.setTimeout(found, 300))));
    return () => (offAbout(), offHit(), offFind(), clearTimeout(soon), clearTimeout(autoTimer));
  });

  function opened() {
    status = 'open';
    sync().then(() => {
      if (cloud.signedIn) load().catch((e) => (cloud.err = String(e)));
    });
    tab = 'hunt';
    refresh();
  }
  // "Delete everything" finished: the vault is gone, so back to making a new one.
  function deleted() {
    entries = [];
    reset();
    tab = 'hunt';
    status = 'none';
  }
  async function lock() {
    await engine.lock();
    entries = [];
    reset();
    status = 'locked';
  }

  // The vault locks itself after 15 minutes without a click or a key press. A running hunt keeps
  // it open, since every find has to go into the vault.
  const IDLE_MS = 15 * 60 * 1000;
  let touched = Date.now();
  let ticked = 0;
  const touch = () => (touched = Date.now());
  $effect(() => {
    const offTick = engine.onTick(() => (ticked = Date.now()));
    const timer = window.setInterval(() => {
      const hunting = Date.now() - ticked < 5000;
      if (hunting) touch();
      else if (status === 'open' && Date.now() - touched > IDLE_MS) lock();
    }, 20000);
    return () => (offTick(), clearInterval(timer));
  });
</script>

<svelte:window onpointerdown={touch} onkeydown={touch} onwheel={touch} />

<div class="shell">
  <header data-tauri-drag-region>
    <div class="logo" data-tauri-drag-region>
      <svg viewBox="0 0 24 24" fill="none">
        <defs>
          <linearGradient id="lg" x1="0" x2="24" y1="0" y2="0" gradientUnits="userSpaceOnUse">
            <stop stop-color="#9945ff" /><stop offset=".5" stop-color="#19d3f3" /><stop offset="1" stop-color="#14f195" />
          </linearGradient>
        </defs>
        <path d="M2 5l5.5 14L13 5M11 5l5.5 14L22 5" stroke="url(#lg)" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" />
      </svg>
      VanityVault
    </div>
    <div class="wc">
      <button aria-label="Minimize" onclick={win.minimize}><svg viewBox="0 0 10 10"><path d="M1 5h8" /></svg></button>
      <button aria-label="Maximize" onclick={win.toggleMaximize}><svg viewBox="0 0 10 10"><rect x="1.5" y="1.5" width="7" height="7" /></svg></button>
      <button aria-label="Close" class="x" onclick={win.close}><svg viewBox="0 0 10 10"><path d="M1.5 1.5l7 7M8.5 1.5l-7 7" /></svg></button>
    </div>
  </header>

  {#if status === 'open'}
    <nav>
      <button class:on={tab === 'hunt'} onclick={() => (tab = 'hunt')}>Hunt</button>
      <button class:on={tab === 'vault'} onclick={() => (tab = 'vault')}>Vault <span>{entries.length || ''}</span></button>
      <button class:on={tab === 'backup'} onclick={() => (tab = 'backup')}>Backup <span class:ended={!!cloud.ended}>{cloud.signedIn ? 'on' : cloud.ended ? 'sign in' : 'off'}</span></button>
      <button class:on={tab === 'faq'} onclick={() => (tab = 'faq')}>FAQ</button>
      <button class:on={tab === 'about'} onclick={() => (tab = 'about')}>About</button>
      <div class="eng">
        <button class="more" aria-label="Engine details" title="Engine details" onclick={() => (engineOpen = true)}>
          {#if askShare}<i></i>{/if}<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M3 8h9M8.5 4.5 12 8l-3.5 3.5" /></svg>
        </button>
        <div class="label">Engine</div>
        {#if about.card.state === 'ready'}
          <b>GPU</b>
          <div>{about.card.name}</div>
        {:else}
          <b>CPU</b>
          {#if about.threads}<div>{about.threads} threads on this PC</div>{/if}
          {#if about.card.state === 'starting'}
            <div class="busy-pulse shaders">Compiling shaders</div>
            <div class="soon">
              One-time setup for your GPU, about 2&ndash;4 minutes. You can hunt right away: it starts on the CPU and moves to the GPU
              by itself when the shaders are done.
            </div>
          {:else}
            <div class="soon">No usable GPU found, so hunts run on the CPU.</div>
          {/if}
        {/if}
      </div>
      <button class="lock" onclick={lock}>Lock vault</button>
    </nav>

    <main>
      <div class="pane" class:show={tab === 'hunt'}><Hunt {about} onOpenVault={() => (tab = 'vault')} /></div>
      {#if tab === 'vault'}<div class="pane show"><Vault {entries} onHunt={() => (tab = 'hunt')} onBackup={() => (tab = 'backup')} onChanged={refresh} onDeleted={deleted} /></div>{/if}
      {#if tab === 'backup'}<div class="pane show"><Backup {entries} onOpenVault={() => (tab = 'vault')} /></div>{/if}
      {#if tab === 'faq'}<div class="pane show"><Faq /></div>{/if}
      {#if tab === 'about'}<div class="pane show"><AboutScreen /></div>{/if}
    </main>
  {:else if status}
    <main class="full">{#key status}<Gate {status} onOpen={opened} />{/key}</main>
  {/if}
  {#if engineOpen}<EngineSheet onClose={() => (engineOpen = false)} onChanged={() => engine.engineDetails().then((d) => (details = d))} />{/if}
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
  .logo {
    display: flex;
    align-items: center;
    gap: 9px;
    font-weight: 600;
    font-size: 13.5px;
    letter-spacing: -0.02em;
  }
  .logo svg {
    width: 17px;
    height: 17px;
    pointer-events: none;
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
  }
  .eng {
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
  .pane {
    position: absolute;
    inset: 0;
    display: none;
  }
  .pane.show {
    display: block;
  }
</style>
