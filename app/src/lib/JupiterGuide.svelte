<script lang="ts">
  import { focus, trap } from './focus';
  // "Use in Jupiter Wallet": a click-by-click guide for importing one key into the Jupiter Wallet
  // browser extension. The app does not talk to the wallet: it copies the secret key (out of
  // clipboard history, cleared after 30 seconds) and shows what to click. The pictures are drawn
  // here, after the extension's import screens of December 2026.
  import { engine } from './engine';
  import Addr from './Addr.svelte';
  import logo from '../assets/jupiter.svg';

  let { address, prefixLen, suffixLen, onClose }: { address: string; prefixLen: number; suffixLen: number; onClose: () => void } = $props();

  const steps = [
    { t: 'Open the wallet list', p: 'Open Jupiter Wallet in your browser. Click <b>the wallet name at the top</b> to open the list of wallets, then <b>Add New Wallet</b> at the bottom.' },
    { t: 'Import, not create', p: 'On the welcome screen, click <b>Import an existing wallet</b>.' },
    { t: 'Choose Private Key', p: 'A vanity address has no seed phrase, so click <b>Private Key</b>.' },
    { t: 'Paste the key', p: 'Type your vault password and copy the secret key here. Paste it into the box in Jupiter Wallet and click <b>Next</b>.' },
    { t: 'Check the address', p: 'Finish the import in Jupiter Wallet. The new wallet it shows must have exactly this address. Your wallet\'s seed phrase does <b>not</b> back up an imported key, so keep it in this vault or in VanityCloud too.' },
  ];
  let at = $state(0);
  let copied = $state(false);
  let pw = $state('');
  let busy = $state(false);
  let err = $state('');
  let timer = 0;

  async function copyKey() {
    if (!pw || busy) return;
    err = '';
    busy = true;
    try {
      // The core checks the password and puts the key on the clipboard itself: it never passes
      // through this window.
      await engine.copySecret(address, pw);
      pw = '';
      copied = true;
      clearTimeout(timer);
      timer = window.setTimeout(() => (copied = false), 30000);
    } catch (e) {
      err = String(e);
    }
    busy = false;
  }
  const onKey = (e: KeyboardEvent) => {
    if (e.key === 'Escape') onClose();
    // Arrow keys belong to the password box while it has the focus.
    else if (e.target instanceof HTMLInputElement) return;
    else if (e.key === 'ArrowRight' && at < steps.length - 1) at++;
    else if (e.key === 'ArrowLeft' && at > 0) at--;
  };
</script>

<svelte:window onkeydown={onKey} />

<div class="veil">
  <div class="sheet" role="dialog" aria-modal="true" use:trap aria-labelledby="jup-t">
    <div class="label"><img class="mark" src={logo} alt="" />Use in Jupiter Wallet &middot; step {at + 1} of {steps.length}</div>
    <h2 id="jup-t">{steps[at].t}</h2>
    <!-- eslint-disable-next-line svelte/no-at-html-tags -->
    <p>{@html steps[at].p}</p>

    <!-- What the extension shows at this step, with the thing to click lit up. -->
    <div class="shot" aria-hidden="true">
      {#if at === 0}
        <div class="jw">
          <div class="sel hit"><i></i><span>Wallet 1</span><em>&#9662;</em><u>1</u></div>
          <div class="wl"><i></i><span>Wallet 1</span></div>
          <div class="wl"><i></i><span>Wallet 2</span></div>
          <div class="jb dark hit">Add New Wallet <em>+</em><u>2</u></div>
        </div>
      {:else if at === 1}
        <div class="jw mid">
          <img class="orb" src={logo} alt="" />
          <div class="jt">Welcome to Jupiter Wallet</div>
          <div class="jb lime off">Create a new wallet <em>&rarr;</em></div>
          <div class="jb line hit">Import an existing wallet <em>+</em></div>
        </div>
      {:else if at === 2}
        <div class="jw">
          <div class="jh">&larr;&ensp;Import Existing Wallet</div>
          <div class="opt off"><i></i><span><b>Seed Phrase</b>Import your existing seed phrase</span></div>
          <div class="opt hit"><i></i><span><b>Private Key</b>Import your existing private key</span></div>
          <div class="opt off"><i></i><span><b>Jupiter ID</b>Email or social sign-in</span></div>
          <div class="opt off"><i></i><span><b>Hardware Wallet</b>Connect to your hardware wallet</span></div>
        </div>
      {:else if at === 3}
        <div class="jw">
          <div class="jh">&larr;&ensp;Import Private Key</div>
          <div class="area" class:full={copied}>{copied ? '••••••••••••••••••••••••••••••••••••••••••••••••••••••••••••' : 'Enter your private key here'}</div>
          <div class="jb lime" class:hit={copied}>Next</div>
        </div>
      {:else}
        <div class="jw mid wide">
          <div class="tick">&#10003;</div>
          <div class="match mono"><Addr address={address} prefixLen={prefixLen} suffixLen={suffixLen} /></div>
        </div>
      {/if}
    </div>

    <div class="under">
    {#if at === 0}
      <div class="hint">New to Jupiter Wallet? Then it opens on the welcome screen: go on to the next step.</div>
    {:else if at === 1}
      <div class="hint">"Create a new wallet" would make a brand new address, not this one.</div>
    {:else if at === 2}
      <div class="hint">The key is copied in the next step, in a form Jupiter Wallet accepts (base58).</div>
    {:else if at === 3}
      <div class="row">
        <input class="in pw" type="password" bind:value={pw} placeholder="Vault password" use:focus onkeydown={(ev) => ev.key === 'Enter' && copyKey()} />
        <button class="btn pri sm" disabled={!pw || busy} onclick={copyKey}>{busy ? 'Checking' : copied ? 'Copied. Clears in 30 s' : 'Copy secret key'}</button>
      </div>
      <div class="hint" class:bad={!!err}>
        {err || 'Paste it only into the Jupiter Wallet extension itself. Never into a website, a chat or a form: anyone who gets this key can take everything in the wallet.'}
      </div>
    {:else if at === 4}
      <div class="hint">Same address? Then you are done. A different one? Remove that wallet in Jupiter Wallet and start again.</div>
    {/if}
    </div>

    <div class="foot">
      <div class="pips">
        {#each steps as _, i (i)}<i class:on={i === at}></i>{/each}
      </div>
      <div class="row end">
        {#if at > 0}<button class="btn sm" onclick={() => at--}>Back</button>{/if}
        {#if at < steps.length - 1}
          <button class="btn sm" class:pri={at !== 3} onclick={() => at++}>Next</button>
        {:else}
          <button class="btn pri sm" onclick={onClose}>Done</button>
        {/if}
      </div>
    </div>
  </div>
</div>

<style>
  .sheet {
    width: min(560px, 100%);
  }
  .sheet p {
    min-height: 44px;
    margin-bottom: 12px;
  }
  .under {
    min-height: 106px;
  }
  /* The drawn extension window. Jupiter's lime marks what to click. */
  .shot {
    --lime: #c7f284;
    display: grid;
    place-items: center;
    height: 286px;
    padding: 14px;
    border: 1px solid var(--line);
    border-radius: 14px;
    background: radial-gradient(120% 90% at 50% 0%, #1c2a1c, #0c100d 70%);
  }
  .jw {
    display: flex;
    flex-direction: column;
    gap: 7px;
    width: 300px;
    padding: 14px;
    border-radius: 14px;
    background: #17181b;
    color: #e9eaec;
    font-size: 12.5px;
    animation: enter 0.35s var(--ease);
  }
  .jw.mid {
    align-items: center;
    background: none;
    gap: 9px;
  }
  .jw.mid > .jb {
    width: 100%;
  }
  .jw.wide {
    width: 100%;
  }
  .jh {
    margin-bottom: 4px;
    font-size: 13.5px;
    font-weight: 600;
  }
  .jt {
    margin-bottom: 8px;
    font-size: 17px;
    font-weight: 600;
  }
  .orb {
    width: 50px;
    height: 50px;
  }
  .mark {
    width: 16px;
    height: 16px;
    margin-right: 8px;
    vertical-align: -3px;
  }
  .jb {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 10px;
    position: relative;
    height: 36px;
    border-radius: 10px;
    font-weight: 600;
  }
  .jb em {
    position: absolute;
    right: 14px;
    font-style: normal;
    font-weight: 400;
  }
  .jb.lime {
    background: var(--lime);
    color: #0b0d0a;
  }
  .jb.dark {
    background: #26282c;
  }
  .jb.line {
    border: 1px solid #3a3d42;
  }
  .wl,
  .opt {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 6px 10px;
    border-radius: 10px;
    background: #222428;
  }
  .wl {
    opacity: 0.4;
  }
  /* The wallet selector at the top of the extension. */
  .sel {
    display: flex;
    align-items: center;
    gap: 8px;
    position: relative;
    align-self: flex-start;
    margin-bottom: 8px;
    padding: 6px 12px 6px 7px;
    border-radius: 999px;
    background: #26282c;
    font-weight: 600;
  }
  .sel i {
    width: 20px;
    height: 20px;
    border-radius: 50%;
    background: #33402c;
  }
  .sel em {
    font-style: normal;
    color: #9a9da3;
  }
  /* The order to click in. */
  .jw u {
    display: grid;
    place-items: center;
    position: absolute;
    right: -30px;
    top: 50%;
    width: 20px;
    height: 20px;
    margin-top: -10px;
    border-radius: 50%;
    background: var(--lime);
    color: #0b0d0a;
    font-size: 11.5px;
    font-weight: 700;
    text-decoration: none;
  }
  .wl i,
  .opt i {
    flex: none;
    width: 22px;
    height: 22px;
    border-radius: 50%;
    background: #33402c;
  }
  .opt span {
    display: flex;
    flex-direction: column;
    color: #9a9da3;
    font-size: 11px;
    line-height: 1.35;
  }
  .opt b {
    color: #e9eaec;
    font-size: 12.5px;
    font-weight: 600;
  }
  .off {
    opacity: 0.32;
  }
  /* The one to click: a lime ring that breathes. */
  .hit {
    outline: 2px solid var(--lime);
    outline-offset: 3px;
    animation: ring 1.6s ease-in-out infinite;
  }
  @keyframes ring {
    50% {
      outline-offset: 6px;
      box-shadow: 0 0 26px rgb(199 242 132 / 0.35);
    }
  }
  .area {
    height: 96px;
    padding: 10px 12px;
    border: 1px solid #2c2e33;
    border-radius: 10px;
    background: #0a0a0b;
    color: #6d7077;
    word-break: break-all;
  }
  .area.full {
    color: #e9eaec;
    letter-spacing: 0.08em;
  }
  .tick {
    display: grid;
    place-items: center;
    width: 46px;
    height: 46px;
    border-radius: 50%;
    background: rgb(20 241 149 / 0.12);
    color: var(--green);
    font-size: 22px;
  }
  .match {
    max-width: 100%;
    padding: 10px 12px;
    border-radius: 10px;
    background: var(--ink);
    color: var(--text);
    font-size: 13px;
    white-space: nowrap;
    text-align: center;
    user-select: text;
  }
  .row {
    display: flex;
    gap: 8px;
    margin-top: 14px;
  }
  .in.pw {
    flex: 1;
    min-width: 0;
    height: 36px;
    margin: 0;
    padding: 0 14px;
    border-radius: 10px;
    font-size: 13.5px;
  }
  .hint {
    margin-top: 12px;
    font-size: 13px;
  }
  .foot {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-top: 18px;
  }
  .foot .row {
    margin-top: 0;
  }
  .pips {
    display: flex;
    gap: 7px;
  }
  .pips i {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: var(--line2);
    transition: background 0.2s;
  }
  .pips i.on {
    background: var(--green);
  }
</style>
