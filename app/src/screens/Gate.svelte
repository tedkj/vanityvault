<script lang="ts">
  import { engine, type Opened, type Status, type Strength } from '../lib/engine';
  import KeyCard from '../lib/KeyCard.svelte';

  // `hunting`: a hunt is running under the locked vault, and `onStopHunt` stops it.
  // `finished`: a hunt found what it was after while the vault was locked.
  // `onAside`: the vault file was moved aside, to where it says, and there is no vault now.
  // `note`: something that went wrong when the vault locked, for the user to read.
  let {
    status,
    onOpen,
    hunting = false,
    finished = false,
    note = '',
    onStopHunt = () => {},
    onAside = () => {},
  }: { status: Status; onOpen: () => void; onAside?: (path: string) => void; hunting?: boolean; finished?: boolean; note?: string; onStopHunt?: () => void } = $props();

  // The gate is remounted whenever the status changes, so reading it once is right.
  // svelte-ignore state_referenced_locally
  // 'notice' is the warning after the vault opened as an older or changed file (see `found`).
  let mode = $state<'password' | 'recovery' | 'unlock' | 'forgot' | 'notice' | 'aside'>(status === 'none' ? 'password' : 'unlock');
  let found = $state<Opened>('open');
  let password = $state('');
  let confirm = $state('');
  let recoveryIn = $state('');
  let recoveryOut = $state('');
  let saved = $state(false);
  let busy = $state(false);
  let locking = $state(false);
  let err = $state('');
  let strength = $state<Strength>({ score: 0, ok: false, hint: '' });

  const setting = $derived(mode === 'password' || mode === 'forgot');
  const ready = $derived(
    mode === 'notice' || mode === 'aside' ? true : mode === 'unlock' ? !!password : setting ? strength.ok && password === confirm && (mode === 'password' || !!recoveryIn.trim()) : saved,
  );
  const words = ['Too easy to guess', 'Too easy to guess', 'Weak', 'Almost there', 'Strong'];

  $effect(() => {
    const p = password;
    if (!setting) return;
    let live = true;
    strength = { score: 0, ok: false, hint: '' };
    engine.passwordCheck(p).then((s) => live && (strength = s));
    return () => (live = false);
  });

  async function go() {
    if (!ready || busy) return;
    if (mode === 'recovery') return onOpen();
    busy = true;
    err = '';
    try {
      if (mode === 'password') {
        recoveryOut = await engine.create(password);
        mode = 'recovery';
      } else if (mode === 'aside') {
        onAside(await engine.vaultSetAside());
      } else if (mode === 'notice') {
        await engine.vaultAccept();
        onOpen();
      } else {
        found = await (mode === 'unlock' ? engine.unlock(password) : engine.recover(recoveryIn, password));
        if (found === 'open') onOpen();
        else mode = 'notice';
      }
      password = confirm = recoveryIn = '';
    } catch (e) {
      err = String(e);
    }
    busy = false;
  }
  function swap(m: typeof mode) {
    mode = m;
    password = confirm = recoveryIn = err = '';
  }
  // A failed write can leave the vault open. Keep the warning and the retry button in that case.
  async function back() {
    if (busy) return;
    locking = busy = true;
    try {
      await engine.lock();
      swap('unlock');
    } catch (e) {
      if ((await engine.status().catch(() => 'open')) !== 'open') swap('unlock');
      err = String(e);
    } finally {
      locking = busy = false;
    }
  }
  // The core locked the vault by itself while a warning was up: "Open anyway" would only fail,
  // so the screen goes back to asking for the password.
  $effect(() =>
    engine.onLocked(() => {
      if (mode === 'notice') swap('unlock');
    }),
  );
  $effect(() =>
    engine.onLockFailed((why) => {
      if (mode === 'notice') err = why;
    }),
  );
  // The recovery key is on screen and has not been saved yet. It is shown this once only, so the
  // idle lock must not take the screen away: showing it counts as activity.
  $effect(() => {
    if (mode !== 'recovery') return;
    engine.touch();
    engine.keyOnScreen(true);
    const id = setInterval(() => engine.touch(), 60_000);
    return () => (clearInterval(id), engine.keyOnScreen(false));
  });
  const enter = (e: KeyboardEvent) => e.key === 'Enter' && go();
</script>

<div class="gate">
  <div class="card">
    {#if mode === 'password'}
      <div class="label">Step 1 of 2</div>
      <h1>First, a password for your <em class="s">vault.</em></h1>
      <p class="lead">
        Every key you find is kept on this PC in one encrypted file, and your vault password locks it. Nobody can reset it for you, us included.
      </p>
      {#if note}<div class="hint aside">{note}</div>{/if}
      <div class="hint">Backed up to VanityCloud on another PC? Make a vault here first, then sign in under Backup to bring your keys over.</div>
      <div class="hint">A vault is only as safe as the PC it is on. For larger amounts, use a PC you know is clean.</div>
    {:else if mode === 'recovery'}
      <div class="label">Step 2 of 2</div>
      <h1>Your vault recovery <em class="s grad">key.</em></h1>
      <p class="lead">
        If you ever forget your vault password, this is the only other way in. It's shown this one time only, so print it or write it down and keep
        it somewhere safe. If you lose it, you can make a new one in the Vault, as long as you still know the password.
      </p>
      <KeyCard kind="vault" value={recoveryOut} />
      <label class="tick"><input type="checkbox" bind:checked={saved} /> I have saved my vault recovery key</label>
    {:else if mode === 'unlock'}
      <div class="label">Vault locked</div>
      <h1>Welcome <em class="s">back.</em></h1>
      <p class="lead">Type your vault password to open the vault.</p>
      {#if note}<div class="hint bad" role="alert">{note}</div>{/if}
      {#if hunting}
        <div class="hint live">
          <i></i>Your hunt is still running. What it finds is locked into the vault file and joins your keys when you unlock.
          <button class="stop" onclick={onStopHunt}>Stop the hunt</button>
        </div>
      {:else if finished}
        <div class="hint live done"><i></i>The hunt finished. What it found is locked into the vault file and joins your keys when you unlock.</div>
      {/if}
    {:else if mode === 'notice' && found === 'older'}
      <div class="label">Check this first</div>
      <h1>This is an <em class="s">older</em> vault file.</h1>
      <p class="lead">
        This PC last saved a newer version of your vault than the file that is here now, so keys you found since then may be missing. It happens
        when a backup or a sync tool puts an old file back.
      </p>
      <p class="lead">Any key in it that can't be read is left out of your list, but stays in the file. A find still waiting for your unlock that can't be read is not kept.</p>
      <p class="lead">If that was you, open it. If not, lock it and put the newer file back first.</p>
      {#if hunting}<p class="lead">Your hunt's finds since the lock are kept in this file when you lock it, so stop the hunt before you replace the file.</p>{/if}
    {:else if mode === 'notice' && found === 'damaged'}
      <div class="label">Check this first</div>
      <h1>Part of this vault file is <em class="s">damaged.</em></h1>
      <p class="lead">
        Some of what is in it can't be read. Every key that can be read is fine and still yours. A failing disk can do this, and so can another
        program that wrote to the file or took keys out of it.
      </p>
      <p class="lead">
        If you have an older copy of the file, lock it and put that back. Or open it and carry on with the keys that are left: a key that can't be
        read stays in the file, unused. (A find still waiting for your unlock that can't be read is not kept.) Keys you backed up can be restored from VanityCloud.
      </p>
    {:else if mode === 'aside'}
      <div class="label">Start again</div>
      <h1>Set this vault <em class="s">aside.</em></h1>
      <p class="lead">
        Without the vault password or the vault recovery key, nobody can open this vault, us included. You can set it aside and start a new one
        on this PC.
      </p>
      <p class="lead">Nothing is deleted. The old file gets a new name and stays where it is, in case the password or the recovery key turns up.</p>
    {:else if mode === 'notice'}
      <div class="label">Check this first</div>
      <h1>This vault file was <em class="s">changed.</em></h1>
      <p class="lead">
        The file is not as VanityVault last saved it. A key may have been removed, an earlier password may have been put back, or another
        program has written to the file. The keys that are here are intact and still yours.
      </p>
      <p class="lead">Open it to carry on with these keys, or lock it and put back a copy you trust.</p>
    {:else}
      <div class="label">Recovery</div>
      <h1>Open it with your recovery <em class="s">key.</em></h1>
      <p class="lead">Type the vault recovery key you saved when you made the vault, then choose a new vault password.</p>
      <span class="kt vault fld">Vault recovery key</span>
      <!-- svelte-ignore a11y_autofocus -->
      <input
        class="in mono"
        bind:value={recoveryIn}
        placeholder="XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX"
        spellcheck="false"
        autocomplete="off"
        oncopy={(e) => e.preventDefault()}
        oncut={(e) => e.preventDefault()}
        autofocus
      />
    {/if}

    {#if mode !== 'recovery' && mode !== 'notice' && mode !== 'aside'}
      <!-- svelte-ignore a11y_autofocus -->
      <input
        class="in"
        type="password"
        bind:value={password}
        placeholder={mode === 'forgot' ? 'New vault password' : 'Vault password'}
        autofocus={mode !== 'forgot'}
        onkeydown={enter}
      />
      {#if setting}
        <div class="meter" data-score={strength.score}>{#each [1, 2, 3, 4] as n}<i class:lit={strength.score >= n}></i>{/each}</div>
        <div class="hint">
          {#if password}{words[strength.score]}. {strength.ok ? '' : strength.hint || 'A few unrelated words work well.'}{:else}A few unrelated
            words work well, for example four random words.{/if}
        </div>
        <input class="in" type="password" bind:value={confirm} placeholder="Type it again" onkeydown={enter} />
        {#if confirm && confirm !== password}<div class="hint bad" role="alert">The two don't match yet.</div>{/if}
      {/if}
    {/if}

    {#if err}<div class="hint bad" role="alert">{err}</div>{/if}

    <button class="btn pri" disabled={!ready || busy} onclick={go}>
      {#if busy}{locking ? 'Locking' : mode === 'unlock' ? 'Unlocking' : mode === 'notice' ? 'Opening' : mode === 'aside' ? 'Setting it aside' : 'Locking it in'}<span class="dots"></span>
      {:else if mode === 'notice'}Open anyway
      {:else if mode === 'aside'}Set it aside and start new
      {:else if mode === 'password'}Create vault
      {:else if mode === 'recovery'}Continue
      {:else if mode === 'unlock'}Unlock
      {:else}Set new password{/if}
    </button>

    {#if mode === 'unlock'}<button class="link" disabled={busy} onclick={() => swap('forgot')}>Forgot it? Use your vault recovery key</button>{/if}
    {#if mode === 'forgot'}
      <button class="link" disabled={busy} onclick={() => swap('unlock')}>Back to password</button>
      <button class="link" disabled={busy} onclick={() => swap('aside')}>Lost both? Start a new vault</button>
    {/if}
    {#if mode === 'aside'}<button class="link" disabled={busy} onclick={() => swap('forgot')}>Go back</button>{/if}
    {#if mode === 'notice'}<button class="link" disabled={busy} onclick={back}>Lock it again</button>{/if}
  </div>
</div>

<style>
  .aside {
    overflow-wrap: anywhere;
    user-select: text;
  }
  .live {
    margin: 20px 0 14px;
    padding: 10px 12px;
    border: 1px solid rgba(20, 241, 149, 0.28);
    border-radius: 10px;
    color: var(--text);
    line-height: 1.5;
  }
  .live i {
    display: inline-block;
    width: 8px;
    height: 8px;
    margin-right: 8px;
    border-radius: 50%;
    background: var(--green);
    box-shadow: 0 0 10px var(--green);
    animation: live 1.4s ease-in-out infinite;
  }
  .live .stop {
    display: block;
    margin-top: 6px;
    font-size: 13px;
    color: var(--mute);
    text-decoration: underline;
    cursor: pointer;
  }
  .live .stop:hover {
    color: var(--text);
  }
  .live.done i {
    animation: none;
  }
  @keyframes live {
    50% {
      opacity: 0.35;
    }
  }
  .gate {
    height: 100%;
    display: grid;
    place-items: center;
    overflow: auto;
    padding: 30px;
    background: radial-gradient(900px 500px at 50% 0%, rgba(153, 69, 255, 0.07), transparent 70%);
  }
  .card {
    width: min(560px, 100%);
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    animation: enter 0.6s var(--ease);
  }
  h1 {
    margin-top: 14px;
  }
  .btn {
    margin-top: 24px;
    min-width: 190px;
  }
</style>
