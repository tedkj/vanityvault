<script lang="ts">
  import { onDestroy, untrack } from 'svelte';
  import { engine, type BenchmarkEvent } from './engine';
  import { trap } from './focus';

  let { card, onBack }: { card: string; onBack: () => void } = $props();
  // Kept from when this opened: a card that fails in the test has no name until it is set up again.
  const name = untrack(() => card);
  let event = $state<BenchmarkEvent | null>(null);
  let sending = $state(false);
  let stopping = $state(false);
  let error = $state('');
  // This score was sent and no answer came back: it may be stored, so it can't be called private.
  let unsure = $state(false);
  let active = true;
  const running = $derived(event?.phase === 'warmup' || event?.phase === 'measuring');

  async function start() {
    if (running || sending) return;
    error = '';
    stopping = unsure = false;
    event = { phase: 'warmup', remaining: 5 };
    try {
      await engine.engineBenchmark((next) => {
        if (!active) return;
        event = stopping && next.phase === 'done'
          ? { phase: 'failed', message: 'Benchmark cancelled. Nothing was sent.' }
          : next;
        if (next.phase === 'failed' || next.phase === 'done') stopping = false;
      });
    } catch (e) {
      event = { phase: 'failed', message: String(e) };
    }
  }

  async function cancel() {
    if (sending || stopping) return;
    if (!running) return onBack();
    stopping = true;
    try {
      await engine.engineCancelBenchmark();
    } catch (e) {
      stopping = false;
      error = String(e);
    }
  }

  async function share() {
    if (sending || event?.phase !== 'done') return;
    sending = true;
    error = '';
    try {
      // The core holds the score. The window can request a review, never supply a rate.
      const shared = await engine.engineShare();
      if (shared.outcome === 'sent') {
        if (active) onBack();
        return;
      }
      unsure = shared.outcome === 'unconfirmed';
      error = shared.message;
    } catch (e) {
      error = String(e);
    } finally {
      sending = false;
    }
  }

  onDestroy(() => {
    active = false;
    void engine.engineCancelBenchmark().catch(() => {});
  });
</script>

<svelte:window onkeydown={(e) => { if (e.key === 'Escape' && !sending) void cancel(); }} />

<div class="veil">
  <div class="sheet bench" role="dialog" aria-modal="true" use:trap aria-labelledby="bench-title">
    <div class="label">GPU benchmark &middot; Maximum</div>
    <h2 id="bench-title">{event?.phase === 'done' ? 'Your benchmark result' : 'Benchmark your graphics card'}</h2>
    <p class="cardname">{name}</p>

    {#if event?.phase === 'done'}
      <div class="score" role="status">
        <b>{(event.rate / 1e6).toFixed(2)}</b> million keys / second
      </div>
      <p>15-second average after a 5-second warmup. Your own effort setting is unchanged.</p>
      {#if unsure}
        <p class="unsure"><b>This score may have been shared.</b> It was sent, but no clear answer came back. You can send it again: the same run is stored only once.</p>
      {:else}
        <p>Nothing has been shared. Review the score, test version, card, driver, app version and GPU build before choosing whether to share.</p>
      {/if}
    {:else}
      <div class="notice">
        <b>Keep VanityVault in focus for the entire test.</b>
        <p>Pause games, renders and other GPU work. Switching windows discards the result.</p>
      </div>
      {#if event?.phase === 'warmup' || event?.phase === 'measuring'}
        {@const warming = event.phase === 'warmup'}
        {@const stage = warming ? 'Warming up' : 'Measuring speed'}
        <div class="phase" role="status">
          <b>{stopping ? 'Stopping…' : stage}</b>
          <span class="mono">{event.remaining} s left in this step</span>
        </div>
        <progress aria-label={stage} max="20" value={(warming ? 5 : 20) - event.remaining}></progress>
        <p>5 seconds to warm up &middot; 15 seconds to measure</p>
      {:else}
        <p>Allow about 20 seconds. The GPU warms up for 5 seconds, then runs at Maximum for 15 seconds using the same test pattern on every PC.</p>
        <p>Your hunt list stays out of the test. No keys are saved. You’ll see the score before deciding whether to share it.</p>
        {#if event?.phase === 'failed'}<p role="alert" class="bad">{event.message}</p>{/if}
      {/if}
    {/if}
    {#if error}<p class="bad" role="alert">{error}</p>{/if}
    <div class="row end">
      <button class="btn" disabled={sending || stopping} onclick={cancel}>
        {running ? 'Cancel benchmark' : event?.phase === 'done' && !unsure ? 'Keep private' : 'Back'}
      </button>
      {#if !running}
        {#if event?.phase === 'done'}
          <button class="btn pri" disabled={sending} onclick={share}>{unsure ? 'Send again…' : 'Review & share…'}</button>
        {:else}
          <button class="btn pri" onclick={start}>{event?.phase === 'failed' ? 'Try again' : 'Start benchmark'}</button>
        {/if}
      {/if}
    </div>
  </div>
</div>

<style>
  .bench {
    width: min(530px, calc(100vw - 48px));
    max-height: calc(100vh - 100px);
    overflow-y: auto;
  }
  h2 { margin: 10px 0 5px; }
  p { font-size: 14px; line-height: 1.5; color: var(--mute); margin-top: 12px; }
  .cardname { margin: 0; overflow-wrap: anywhere; }
  .notice {
    margin-top: 20px;
    padding: 14px 16px;
    border-left: 3px solid #f5b83d;
    background: rgba(245,184,61,0.07);
    border-radius: 4px 10px 10px 4px;
  }
  .notice b { color: #f5c467; font-weight: 550; }
  .notice p { margin: 5px 0 0; }
  .phase { display: flex; justify-content: space-between; align-items: baseline; margin-top: 22px; }
  .phase span { font-size: 12px; color: var(--mute); }
  progress { width: 100%; height: 8px; border: none; appearance: none; margin-top: 10px; }
  progress::-webkit-progress-bar { border-radius: 4px; background: var(--line); }
  progress::-webkit-progress-value { border-radius: 4px; background: var(--green); transition: width 0.25s; }
  .score { display: flex; gap: 14px; align-items: baseline; color: var(--mute); margin-top: 18px; }
  .score b { color: var(--green); font-size: 48px; letter-spacing: -.04em; font-weight: 550; }
  .bad { color: var(--red); }
  .unsure b { color: #f5c467; font-weight: 550; }
  .end { display: flex; gap: 12px; margin-top: 26px; justify-content: flex-end; }
</style>
