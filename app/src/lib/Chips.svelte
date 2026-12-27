<script lang="ts">
  // Decoration: a processor and a graphics card with data running in and out while they work.
  // `gpuBusy` is the one-time shader compile: the card sits shaded behind an estimate and its caption pulses.
  // `gpuTuning` is the engine finding the card's fastest build while it hunts: a small box sits in front of the card.
  // `gpuBadge` is the outcome ("tuned +4%"): a small pill on the card's top right corner.
  // `cpuVendor` and `gpuVendor` put the maker's name on each chip's top left corner. `gpuChanged` says what is new since the card was last timed.
  type Maker = '' | 'nvidia' | 'amd' | 'intel';
  let {
    cpu,
    gpu,
    gpuBusy,
    gpuTuning = false,
    gpuBackground = false,
    gpuBadge = '',
    gpuVendor = '',
    cpuVendor = '',
    gpuChanged = '',
    cpuNote,
    gpuNote,
  }: {
    cpu: boolean;
    gpu: boolean;
    gpuBusy: boolean;
    gpuTuning?: boolean;
    gpuBackground?: boolean;
    gpuBadge?: string;
    gpuVendor?: Maker;
    cpuVendor?: Maker;
    gpuChanged?: '' | 'driver' | 'card';
    cpuNote: string;
    gpuNote: string;
  } = $props();
  const MAKER = { nvidia: 'NVIDIA', amd: 'AMD', intel: 'Intel', '': '' } as const;

  const side = [46, 62, 78, 94];
  const upDown = [80, 100, 120];
  const blades = [0, 1, 2, 3, 4, 5, 6].map((i) => (i * 360) / 7);
  const fingers = Array.from({ length: 14 }, (_, i) => 62 + i * 8);
  const lanes = [70, 102, 134, 166];

  // Clicking a fan speeds it up, and it heats up with it: cyan, amber, red, then a tornado. Left
  // alone it cools down again. The heat (0 to 1) drives the running CSS animation's own speed, so
  // a fan never jumps. All show: it does nothing to the real card.
  const FANS = [78, 170];
  const funnel = Array.from({ length: 11 }, (_, i) => i);
  let heat = $state([0, 0]);
  const hottest = $derived(Math.max(heat[0], heat[1]));
  const fans: SVGGElement[] = [];
  let frame = 0;
  let before = 0;
  function blow(i: number) {
    if (!gpu) return;
    heat[i] = Math.min(1.15, heat[i] + 0.1);
    if (!frame) ((before = performance.now()), (frame = requestAnimationFrame(cool)));
  }
  function cool(now: number) {
    const dt = Math.min(0.1, (now - before) / 1000);
    before = now;
    heat = heat.map((h) => (h * Math.exp(-dt / 5) - dt * 0.012 > 0 ? h * Math.exp(-dt / 5) - dt * 0.012 : 0));
    heat.forEach((h, i) => fans[i]?.getAnimations().forEach((a) => (a.playbackRate = 1 + 7 * Math.min(1, h) ** 1.4)));
    frame = heat.some((h) => h > 0) ? requestAnimationFrame(cool) : 0;
  }
  $effect(() => () => cancelAnimationFrame(frame));
</script>

<div class="chips">
  <figure class:on={cpu}>
    <svg viewBox="0 0 200 140" aria-hidden="true">
      <defs>
        <linearGradient id="chipg" x1="0" x2="200" y1="0" y2="0" gradientUnits="userSpaceOnUse">
          <stop stop-color="#9945ff" /><stop offset=".5" stop-color="#19d3f3" /><stop offset="1" stop-color="#14f195" />
        </linearGradient>
      </defs>
      {#each side as y, i}
        <path class="wire" d="M0 {y}H58" /><path class="wire" d="M142 {y}H200" />
        <path class="pulse in" style="--i:{i}" d="M0 {y}H58" />
        <path class="pulse out" style="--i:{i + 2}" d="M142 {y}H200" />
        <rect class="pin" x="52" y={y - 2.5} width="6" height="5" rx="1" /><rect class="pin" x="142" y={y - 2.5} width="6" height="5" rx="1" />
      {/each}
      {#each upDown as x, i}
        <path class="wire" d="M{x} 0V28" /><path class="wire" d="M{x} 112V140" />
        <path class="pulse in" style="--i:{i + 1}" d="M{x} 0V28" />
        <path class="pulse out" style="--i:{i + 3}" d="M{x} 112V140" />
        <rect class="pin" x={x - 2.5} y="22" width="5" height="6" rx="1" /><rect class="pin" x={x - 2.5} y="112" width="5" height="6" rx="1" />
      {/each}
      <rect class="body" x="58" y="28" width="84" height="84" rx="10" />
      <rect class="die" x="78" y="48" width="44" height="44" rx="6" />
      <text x="100" y="74">CPU</text>
    </svg>
    {#if cpuVendor}<span class="maker cpu {cpuVendor}">{MAKER[cpuVendor]}</span>{/if}
    <figcaption>{cpuNote}</figcaption>
  </figure>

  <figure class:on={gpu} class:busy={gpuBusy} class:tuning={gpuTuning}>
    {#if gpuBusy}<div class="eta"><span class="label">ETA</span>2&ndash;4 minutes</div>{/if}
    {#if gpuTuning}
      <div class="tune">
        <span class="label"><i></i>Tuning</span>
        {gpuChanged === 'driver' ? 'New driver · ' : gpuChanged === 'card' ? 'New card · ' : ''}{gpuBackground ? 'Timing in the background' : 'Keep this window in focus'}
      </div>
    {/if}
    <div class="art" class:windy={hottest > 0.55} class:shaking={hottest > 0.7} style:--shake="{Math.max(0, hottest - 0.7) * 5}px">
    {#if gpuVendor && !gpuBusy}<span class="maker {gpuVendor}">{MAKER[gpuVendor]}</span>{/if}
    {#if gpuBadge}<span class="badge">{gpuBadge}</span>{/if}
    <svg viewBox="0 0 240 140" aria-hidden="true">
      {#each lanes as x, i}
        <path class="wire" d="M{x} 112V140" />
        <path class="pulse {i % 2 ? 'out' : 'in'}" style="--i:{i}" d="M{x} {i % 2 ? 112 : 140}V{i % 2 ? 140 : 112}" />
      {/each}
      <rect class="pin" x="8" y="22" width="6" height="92" rx="2" />
      <rect class="body" x="18" y="28" width="212" height="76" rx="10" />
      {#each fingers as x}<rect class="pin" x={x} y="104" width="5" height="8" rx="1" />{/each}
      {#each FANS as cx, i}
        <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
        <g class="spinner" class:hot={heat[i] > 0} style="--h:{Math.min(1, heat[i])}; --amber:{Math.min(100, heat[i] * 220)}%; --red:{Math.max(0, Math.min(100, (heat[i] - 0.4) * 200))}%" onclick={() => blow(i)}>
          <circle class="ring" {cx} cy="66" r="29" />
          <g transform="translate({cx} 66)">
            <g class="fan" bind:this={fans[i]}>
              {#each blades as a}<path class="blade" transform="rotate({a})" d="M0 -5C9 -10 17 -18 8 -25C-1 -22 -4 -13 0 -5Z" />{/each}
            </g>
            <circle class="hub" r="5" />
          </g>
        </g>
      {/each}
      <text x="124" y="70">GPU</text>
      <!-- The tornadoes, drawn last so they stand in front of the card. -->
      {#each FANS as cx, i}
        {#if heat[i] > 0.55}
          <g class="tornado" transform="translate({cx} 66)" style:opacity={Math.min(1, (heat[i] - 0.55) * 3)}>
            {#each funnel as k}
              <g class="sway" style="--k:{k}">
                <ellipse class="gust" pathLength="100" cy={-k * 9.5 * Math.min(1, heat[i])} rx={5 + k * 3.1} ry={(5 + k * 3.1) * 0.3} style="--k:{k}; --mix:{100 - k * 9}%" />
              </g>
            {/each}
          </g>
        {/if}
      {/each}
    </svg>
    </div>
    <figcaption class:busy-pulse={gpuBusy} title={gpuNote}>{gpuNote}</figcaption>
  </figure>
</div>

<style>
  .chips {
    display: flex;
    gap: 18px;
    align-items: flex-end;
  }
  figure {
    opacity: 0.38;
    transition: opacity 0.5s;
  }
  /* The drawing sits over the middle of its caption, however long the card's name is. */
  figure {
    position: relative;
    display: flex;
    flex-direction: column;
    align-items: center;
  }
  figure.on,
  figure.busy {
    opacity: 1;
  }
  .busy svg {
    opacity: 0.22;
  }
  .busy text {
    opacity: 0;
  }
  .art {
    position: relative;
  }
  .badge {
    position: absolute;
    top: 13px;
    right: -4px;
    z-index: 1;
    padding: 3px 8px;
    white-space: nowrap;
    font-family: var(--mono);
    font-size: 9.5px;
    letter-spacing: 0.1em;
    text-transform: uppercase;
    color: var(--green);
    background: rgba(8, 9, 11, 0.92);
    border: 1px solid rgba(20, 241, 149, 0.45);
    border-radius: 999px;
    box-shadow: 0 0 14px rgba(20, 241, 149, 0.16);
  }
  .maker {
    position: absolute;
    top: 13px;
    left: -4px;
    z-index: 1;
    padding: 3px 8px;
    white-space: nowrap;
    font-size: 9.5px;
    font-weight: 700;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    background: rgba(8, 9, 11, 0.92);
    border: 1px solid currentColor;
    border-radius: 999px;
  }
  /* The same height as the card's pill, so the two read as a pair. */
  .maker.cpu {
    top: 13px;
    left: 0;
  }
  .maker.nvidia {
    color: #76b900;
  }
  .maker.amd {
    color: #ed1c24;
  }
  .maker.intel {
    color: #3fa9f5;
  }
  .tuning svg {
    opacity: 0.4;
  }
  .tune {
    position: absolute;
    left: 50%;
    top: calc(50% - 13px);
    transform: translate(-50%, -50%);
    z-index: 1;
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 3px;
    padding: 9px 14px;
    white-space: nowrap;
    font-size: 12.5px;
    color: var(--text);
    background: rgba(8, 9, 11, 0.88);
    border: 1px solid rgba(25, 211, 243, 0.4);
    border-radius: 12px;
    box-shadow: 0 0 24px rgba(25, 211, 243, 0.14);
  }
  .tune .label {
    display: inline-flex;
    align-items: center;
    gap: 7px;
  }
  .tune i {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: var(--cyan);
    box-shadow: 0 0 10px var(--cyan);
    animation: rec 1.4s ease-in-out infinite;
  }
  @keyframes rec {
    50% {
      opacity: 0.25;
    }
  }
  .eta {
    position: absolute;
    inset: 0 0 26px;
    z-index: 1;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 4px;
    font-size: 19px;
    font-weight: 500;
    letter-spacing: -0.02em;
    font-variant-numeric: tabular-nums;
  }
  svg {
    display: block;
    height: 124px;
    overflow: visible;
  }
  figcaption {
    white-space: nowrap;
    max-width: 250px;
    overflow: hidden;
    text-overflow: ellipsis;
    font-family: var(--mono);
    font-size: 12.5px;
    letter-spacing: 0.1em;
    text-transform: uppercase;
    color: var(--mute);
    text-align: center;
    margin-top: 8px;
  }
  .on figcaption {
    color: var(--mute);
  }
  .wire {
    stroke: rgba(255, 255, 255, 0.1);
    stroke-width: 1;
    fill: none;
  }
  .pin {
    fill: rgba(255, 255, 255, 0.22);
  }
  .body {
    fill: var(--ink3);
    stroke: rgba(255, 255, 255, 0.16);
  }
  .die {
    fill: #101216;
    stroke: url(#chipg);
    stroke-width: 1.2;
  }
  .on .die {
    animation: glow 1.6s ease-in-out infinite;
  }
  text {
    font-family: var(--mono);
    font-size: 11px;
    letter-spacing: 0.08em;
    fill: var(--mute);
    text-anchor: middle;
  }
  .ring {
    fill: #101216;
    stroke: rgba(255, 255, 255, 0.14);
  }
  .blade {
    fill: rgba(255, 255, 255, 0.2);
  }
  .on .blade {
    fill: rgba(25, 211, 243, 0.55);
  }
  /* From the hunt's cyan through amber to red, by heat. */
  .on .hot .blade {
    fill: color-mix(in srgb, #ff4b3a var(--red), color-mix(in srgb, #ffb13d var(--amber), rgba(25, 211, 243, 0.55)));
  }
  .on .hot .ring {
    stroke: color-mix(in srgb, #ff4b3a var(--red), color-mix(in srgb, #ffb13d var(--amber), rgba(255, 255, 255, 0.14)));
    filter: drop-shadow(0 0 calc(var(--h) * 16px) rgba(255, 90, 50, 0.9));
  }
  .tornado {
    pointer-events: none;
  }
  .gust {
    fill: none;
    stroke: color-mix(in srgb, #ff4b3a var(--mix), #ffd9a0);
    stroke-width: 1.7;
    stroke-linecap: round;
    stroke-dasharray: 34 9 22 35;
    opacity: 0.85;
    animation: whirl calc(0.34s + var(--k) * 0.035s) linear infinite;
  }
  .sway {
    animation: sway 1.3s ease-in-out infinite alternate;
    animation-delay: calc(var(--k) * -0.16s);
  }
  @keyframes whirl {
    to {
      stroke-dashoffset: -100;
    }
  }
  @keyframes sway {
    from {
      transform: translateX(calc(var(--k) * -0.9px));
    }
    to {
      transform: translateX(calc(var(--k) * 0.9px));
    }
  }
  /* The name tags duck while a tornado passes. */
  .badge,
  .maker {
    transition: opacity 0.4s;
  }
  .windy .badge,
  .windy .maker {
    opacity: 0.12;
  }
  .shaking svg {
    animation: shake 0.11s linear infinite;
  }
  @keyframes shake {
    25% {
      transform: translate(var(--shake), calc(var(--shake) * -0.6));
    }
    75% {
      transform: translate(calc(var(--shake) * -1), calc(var(--shake) * 0.5));
    }
  }
  .hub {
    fill: var(--ink3);
    stroke: rgba(255, 255, 255, 0.25);
  }
  .fan {
    transform-origin: 0 0;
  }
  .on .fan {
    animation: spin 0.9s linear infinite;
  }
  /* A short bright dash that travels along each wire: violet going in, green coming out. */
  .pulse {
    fill: none;
    stroke-width: 1.6;
    stroke-linecap: round;
    stroke-dasharray: 7 60;
    stroke-dashoffset: 7;
    opacity: 0;
  }
  .pulse.in {
    stroke: var(--violet);
  }
  .pulse.out {
    stroke: var(--green);
  }
  .on .pulse {
    opacity: 1;
    animation: flow 1.1s linear infinite;
    animation-delay: calc(var(--i) * -0.27s);
  }
  @keyframes flow {
    to {
      stroke-dashoffset: -60;
    }
  }
  @keyframes spin {
    to {
      transform: rotate(360deg);
    }
  }
  @keyframes glow {
    50% {
      filter: drop-shadow(0 0 7px rgba(20, 241, 149, 0.75));
    }
  }
</style>
