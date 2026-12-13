<script lang="ts">
  // The same green arrow as in the Engine window, for the main screens: it shows while the screen
  // in view has more below the fold, and a click scrolls down one screen. `host` is the area the
  // screens are shown in; the screen that scrolls is the `.screen` (or the lock screen's `.gate`) that is visible in it.
  let { host }: { host: HTMLElement | undefined } = $props();

  let below = $state(false);
  let scroller: HTMLElement | null = null;

  function current(): HTMLElement | null {
    if (!host) return null;
    for (const el of host.querySelectorAll<HTMLElement>('.screen, .gate')) if (el.offsetParent) return el;
    return null;
  }

  // Checked at most once a frame: the screens change all the time (a hunt's scrambling letters).
  let queued = 0;
  function check() {
    if (queued) return;
    queued = requestAnimationFrame(() => {
      queued = 0;
      scroller = current();
      below = !!scroller && scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight > 12;
    });
  }

  $effect(() => {
    if (!host) return;
    const el = host;
    // A screen's own scrolling does not bubble, so it is heard on the way down.
    el.addEventListener('scroll', check, true);
    window.addEventListener('resize', check);
    const changed = new MutationObserver(check);
    changed.observe(el, { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ['class', 'open'] });
    check();
    return () => {
      el.removeEventListener('scroll', check, true);
      window.removeEventListener('resize', check);
      changed.disconnect();
      cancelAnimationFrame(queued);
      queued = 0;
    };
  });

  const down = () => scroller?.scrollBy({ top: scroller.clientHeight * 0.8, behavior: 'smooth' });
</script>

{#if below}
  <button class="down" aria-label="More below" onclick={down}>
    <svg viewBox="0 0 16 16" aria-hidden="true"><path d="M8 3v9M4.5 8.5 8 12l3.5-3.5" /></svg>
  </button>
{/if}

<style>
  .down {
    position: absolute;
    bottom: 14px;
    left: 50%;
    z-index: 5;
    display: grid;
    place-items: center;
    width: 34px;
    height: 34px;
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
  @media (prefers-reduced-motion: reduce) {
    .down {
      animation: none;
    }
  }
</style>
