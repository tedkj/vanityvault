<script lang="ts">
  // The Engine window: what this PC hunts with, how the graphics card was tuned, a way to have it
  // timed again, and the one question about sharing the card's speed. Sharing goes through the
  // Send window like every other request, so the exact message is shown before anything leaves.
  import { trap } from './focus';
  import { engine, type EngineDetails } from './engine';
  import type { GpuProfile } from './prefs';

  let { gpuProfile, onClose, onChanged }: { gpuProfile: GpuProfile; onClose: () => void; onChanged: () => void } = $props();

  let d = $state<EngineDetails | null>(null);
  let busy = $state(false);
  let err = $state('');
  let again = $state(false);
  // More of the window lies below the fold: a down arrow says so until the end is in view.
  let sheet = $state<HTMLElement>();
  let below = $state(false);
  const fold = () => (below = !!sheet && sheet.scrollHeight - sheet.scrollTop - sheet.clientHeight > 12);
  $effect(() => {
    void [d, again, err];
    requestAnimationFrame(fold);
  });

  const load = () => engine.engineDetails().then((x) => (d = x));
  load();

  const m = (rate: number) => `${(rate / 1e6).toFixed(rate < 1e8 ? 1 : 0)} million keys a second`;
  const day = (at: number) => new Date(at * 1000).toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric' });
  const VENDOR = { nvidia: 'NVIDIA', amd: 'AMD', intel: 'Intel', '': '' } as const;

  const t = $derived(d?.tuned ?? null);
  const gain = $derived(t && t.stock_rate > 0 && t.alt_rate > 0 ? Math.round((t.alt_rate / t.stock_rate - 1) * 100) : 0);
  const canShare = $derived(!!t && t.stock_rate > 0);

  async function share(yes: boolean) {
    busy = true;
    err = '';
    try {
      await engine.engineShare(yes);
      await load();
      onChanged();
    } catch (e) {
      // "Don't send" in the Send window lands here: nothing went out and the question stays open.
      err = String(e);
    }
    busy = false;
  }

  async function retune() {
    await engine.engineRetune();
    again = true;
    await load();
  }

  const onKey = (e: KeyboardEvent) => e.key === 'Escape' && !busy && onClose();
</script>

<svelte:window onkeydown={onKey} onresize={fold} />

<div class="veil">
  <div class="sheet eng" role="dialog" aria-modal="true" use:trap aria-labelledby="eng-t" bind:this={sheet} onscroll={fold}>
    <div class="label">Engine</div>
    <h2 id="eng-t">What this PC hunts with</h2>

    {#if d}
      <dl>
        <div>
          <dt>Processor</dt>
          <dd>
            <b>{d.cpu || 'Unknown'}</b>
            <span>{d.threads} threads hunt when the graphics card is not in use. With the card working, the processor checks every find.</span>
          </dd>
        </div>
        <div>
          <dt>Graphics card</dt>
          <dd>
            {#if d.card.state === 'ready'}
              <b>{d.card.name}</b>
              <span>{VENDOR[d.card.vendor] ? `${VENDOR[d.card.vendor]} · ` : ''}driver {d.card.driver || 'unknown'}</span>
            {:else if d.card.state === 'starting' || d.card.state === 'restarting'}
              <b>Being set up</b>
              <span>The driver is preparing the key program. Hunts use the processor until it is done.</span>
            {:else}
              <b>None in use</b>
              <span>No usable graphics card was found, so hunts run on the processor.</span>
            {/if}
          </dd>
        </div>
        {#if d.card.state === 'ready'}
          <div>
            <dt>GPU profile</dt>
            <dd>
              <b>{gpuProfile === 'maximum' ? 'Maximum' : 'Desktop'}</b>
              <span>Desktop uses shorter batches to keep your PC responsive. Maximum uses larger batches for speed. It may draw more power and take longer to stop.</span>
              <span>Switch in the sidebar, even during a hunt. The change takes effect between batches.</span>
            </dd>
          </div>
          <div>
            <dt>Tuning</dt>
            <dd>
              {#if d.card.tuning}
                <b class="c">Tuning now</b>
                <span>
                  {d.card.changed === 'driver' ? 'The driver is new since the last time. ' : d.card.changed === 'card' ? 'This card is new on this PC. ' : ''}The
                  app is timing two builds of its key program on real batches and will keep the faster one. The hunt carries on meanwhile.
                </span>
              {:else if t && t.stock_rate > 0}
                <b>
                  {#if t.choice === 'reg128'}Second build in use{gain ? `, ${gain > 0 ? '+' : ''}${gain}%` : ''}{:else if t.alt_rate > 0}Standard build in use: it is the fastest here{:else}Measured{/if}
                </b>
                <span>Timed on {day(t.at)} with driver {t.driver}, app version {t.app}.</span>
                <span class="rows">
                  <i>Standard build</i><em>{m(t.stock_rate)}</em>
                  {#if t.alt_rate > 0}<i>Second build</i><em>{m(t.alt_rate)}</em>{/if}
                  {#if t.best_rate > 0}<i>Best held for 30 seconds</i><em>{m(t.best_rate)}</em>{/if}
                </span>
                <span>Both builds are the same program and are checked against the processor before use. A new driver, a new card or a new app version is timed again by itself.</span>
              {:else if t && t.problem}
                <b>Standard build in use</b>
                <span>The second build could not be used on this card: {t.problem}</span>
              {:else}
                <b>Not measured yet</b>
                <span>It happens by itself during the first hunt on the graphics card.</span>
              {/if}
              {#if t && !d.card.tuning}
                {#if again || t.redo}
                  <span class="ok">The card is timed again the next time VanityVault starts.</span>
                {:else}
                  <button class="btn sm" onclick={retune}>Time it again at next start</button>
                {/if}
              {/if}
            </dd>
          </div>
        {/if}
        {#if canShare && t}
          <div>
            <dt>Share</dt>
            <dd>
              {#if t.shared === 'yes'}
                <b class="g">Shared. Thank you.</b>
                <span>This card's speed helps show honest expected speeds on vanityvault.no.</span>
              {:else}
                <b>{t.shared === 'no' ? 'Not shared' : "Share this card's speed?"}</b>
                <span>
                  It helps us show honest expected speeds on vanityvault.no. What goes: the card's name, its driver version, the app version
                  and the measured speeds. Nothing about you, your vault or your keys, and no account. You see the exact message before it is sent.
                </span>
                <span class="acts">
                  <button class="btn sm pri" disabled={busy} onclick={() => share(true)}>{t.shared === 'no' ? 'Share after all' : 'Share'}&hellip;</button>
                  {#if t.shared === ''}<button class="btn sm" disabled={busy} onclick={() => share(false)}>No thanks</button>{/if}
                </span>
                {#if err}<span class="bad">{err}</span>{/if}
              {/if}
            </dd>
          </div>
        {/if}
      </dl>
    {/if}

    <div class="row end"><button class="btn" disabled={busy} onclick={onClose}>Close</button></div>
    {#if below}
      <button class="down" aria-label="More below" onclick={() => sheet?.scrollTo({ top: sheet.scrollHeight, behavior: 'smooth' })}>
        <svg viewBox="0 0 16 16" aria-hidden="true"><path d="M8 3v9M4.5 8.5 8 12l3.5-3.5" /></svg>
      </button>
    {/if}
  </div>
</div>

<style>
  .eng {
    width: min(640px, calc(100vw - 48px));
    max-height: calc(100vh - 80px);
    overflow-y: auto;
  }
  .down {
    position: sticky;
    bottom: -24px;
    left: 50%;
    display: grid;
    place-items: center;
    width: 34px;
    height: 34px;
    margin: -34px 0 0;
    transform: translateX(-50%);
    border: 1px solid rgba(20, 241, 149, 0.45);
    border-radius: 50%;
    background: var(--ink2);
    color: var(--green);
    box-shadow: 0 0 18px rgba(20, 241, 149, 0.25);
    animation: nudge 1.6s ease-in-out infinite;
  }
  .down svg {
    width: 15px;
    height: 15px;
    fill: none;
    stroke: currentColor;
    stroke-width: 1.7;
    stroke-linecap: round;
    stroke-linejoin: round;
  }
  @keyframes nudge {
    50% {
      transform: translate(-50%, 5px);
      box-shadow: 0 0 26px rgba(20, 241, 149, 0.5);
    }
  }
  dl {
    margin-top: 18px;
    border-top: 1px solid var(--line);
  }
  dl > div {
    display: grid;
    grid-template-columns: 120px 1fr;
    gap: 16px;
    padding: 16px 0;
    border-bottom: 1px solid var(--line);
  }
  dt {
    font-family: var(--mono);
    font-size: 11.5px;
    letter-spacing: 0.1em;
    text-transform: uppercase;
    color: var(--mute);
    padding-top: 3px;
  }
  dd {
    display: grid;
    gap: 6px;
    justify-items: start;
  }
  dd b {
    font-weight: 500;
  }
  dd span {
    font-size: 13.5px;
    line-height: 1.55;
    color: var(--mute);
  }
  dd .c {
    color: var(--cyan);
  }
  dd .g,
  dd .ok {
    color: var(--green);
  }
  dd .bad {
    color: var(--red);
  }
  .rows {
    display: grid;
    grid-template-columns: auto auto;
    gap: 3px 18px;
    margin: 4px 0;
  }
  .rows i {
    font-style: normal;
  }
  .rows em {
    font-style: normal;
    color: var(--text);
    font-variant-numeric: tabular-nums;
  }
  .acts {
    display: flex;
    gap: 8px;
    margin-top: 4px;
  }
  dd .btn {
    margin-top: 4px;
  }
  .row.end {
    justify-content: flex-end;
    margin-top: 20px;
  }
</style>
