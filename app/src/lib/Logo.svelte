<script lang="ts">
  // The mark in the title bar. A shackle drops into it while the vault is locked, which makes it a
  // padlock, and springs off on unlocking. Seven quick clicks send the name off on a hunt.
  import { hunted, POKES } from './eggs';
  import { calm } from './format';

  let { locked }: { locked: boolean } = $props();
  const NAME = 'VanityVault';
  let name = $state(NAME);
  let live = $state(false);
  let clicks = 0;
  let last = 0;
  let next = 0;
  let timer = 0;

  function poke() {
    if (live) return;
    const now = Date.now();
    clicks = now - last < 700 ? clicks + 1 : 1;
    last = now;
    if (clicks < 7) return;
    clicks = 0;
    const word = POKES[next++ % POKES.length];
    live = true;
    hunt(word, () => (timer = window.setTimeout(() => hunt(NAME, () => (live = false)), 2400)));
  }
  /** Scrambles what stands there, grows or shrinks it to the new word's length, then locks the
   *  word in letter by letter. */
  function hunt(word: string, then: () => void) {
    const from = name.length;
    let frame = 0;
    const step = () => {
      const done = calm ? word.length : Math.max(0, Math.floor((frame - 12) / 4));
      const len = Math.round(from + (word.length - from) * Math.min(1, frame++ / 12));
      name = done ? hunted(word, done) : hunted('', 0, len);
      if (done < word.length) timer = window.setTimeout(step, 45);
      else then();
    };
    step();
  }
  $effect(() => () => clearTimeout(timer));
</script>

<!-- Not part of the drag region: there, a double click would maximize the window. -->
<button class="logo" class:locked class:live tabindex="-1" onclick={poke}>
  <svg viewBox="0 0 24 24" fill="none" aria-hidden="true">
    <defs>
      <linearGradient id="lg" x1="0" x2="24" y1="0" y2="0" gradientUnits="userSpaceOnUse">
        <stop stop-color="#9945ff" /><stop offset=".5" stop-color="#19d3f3" /><stop offset="1" stop-color="#14f195" />
      </linearGradient>
    </defs>
    <g class="vv"><path d="M2 5l5.5 14L13 5M11 5l5.5 14L22 5" /></g>
    <path class="shackle" d="M6 9V5.5a6 6 0 0 1 12 0V9" />
  </svg>
  <span>{name}</span>
</button>

<style>
  .logo {
    display: flex;
    align-items: center;
    gap: 9px;
    height: 100%;
    font-weight: 600;
    font-size: 13.5px;
    letter-spacing: -0.02em;
    cursor: default;
    outline: 0;
  }
  .live span {
    font-family: var(--mono);
    font-weight: 500;
    color: var(--green);
  }
  svg {
    width: 17px;
    height: 17px;
    overflow: visible;
  }
  path {
    stroke: url(#lg);
    stroke-width: 2.2;
    stroke-linecap: round;
    stroke-linejoin: round;
  }
  .vv {
    transform-origin: 12px 19px;
    transition: transform 0.45s var(--ease);
  }
  .locked .vv {
    transform: translateY(2px) scale(0.86);
  }
  /* Open: lifted, tilted around its right leg and out of sight. */
  .shackle {
    transform-origin: 18px 9px;
    transform: translateY(-5px) rotate(38deg);
    opacity: 0;
    transition:
      transform 0.4s var(--ease),
      opacity 0.3s 0.12s;
  }
  .locked .shackle {
    transform: none;
    opacity: 1;
    transition:
      transform 0.42s cubic-bezier(0.5, 1.9, 0.5, 1) 0.1s,
      opacity 0.12s 0.1s;
  }
</style>
