<script lang="ts">
  import { focus, focusIf, trap } from '../lib/focus';
  // The VanityCloud account. The keys themselves are backed up, restored and removed in the Vault.
  import { engine, type Entry, type Strength } from '../lib/engine';
  import { prefs } from '../lib/prefs';
  import NewRecovery from '../lib/NewRecovery.svelte';
  import { cloud, newKey, sync as syncCloud, load } from '../lib/cloud.svelte';

  let { entries, onOpenVault, onAuto }: { entries: Entry[]; onOpenVault: () => void; onAuto: () => void } = $props();
  let auto = $state(prefs.autoBackup);
  let autoError = $state('');
  function setAuto(box: HTMLInputElement) {
    const wanted = box.checked;
    prefs.autoBackup = wanted;
    auto = prefs.autoBackup;
    // A failed write leaves state unchanged, so reset the native checkbox too.
    box.checked = auto;
    autoError = auto === wanted ? '' : `Could not save this setting. Automatic backup is still ${auto ? 'on' : 'off'}.`;
    if (wanted && auto) onAuto();
  }

  type Mode = 'intro' | 'create' | 'signin' | 'forgot';

  const signedIn = $derived(cloud.signedIn);
  const username = $derived(cloud.username);
  let mode = $state<Mode>('intro');
  let panel = $state<'' | 'password' | 'recovery' | 'delete'>('');

  let name = $state('');
  let password = $state('');
  let confirm = $state('');
  let current = $state('');
  let recoveryIn = $state('');
  // The vault password, asked whenever an account is tied to this vault or the tie is cut: a new
  // account, an account the vault does not remember yet, and forgetting the remembered one.
  let vaultPw = $state('');
  let forgetPw = $state('');
  const tying = $derived(
    mode === 'create' || ((mode === 'signin' || mode === 'forgot') && (name.trim().toLowerCase() !== cloud.remembered || !cloud.marked)),
  );
  let agreed = $state(false);
  let strength = $state<Strength>({ score: 0, ok: false, hint: '' });

  // What is running right now ('' when idle), the last error and the last good news.
  let busy = $state('');
  let err = $state('');
  // Why the listing could not be fetched. Gone once it has been (`keepListed` tries again).
  let listErr = $state('');
  let note = $state('');

  const setting = $derived(mode === 'create' || mode === 'forgot' || panel === 'password');
  const fresh = $derived(strength.ok && password === confirm);
  const canSignIn = $derived(!!name.trim() && !!password && (!tying || !!vaultPw) && !busy);
  const here = $derived(new Set(entries.map((e) => e.address)));
  const there = $derived(new Set(cloud.remote.map((e) => e.address)));
  const pcOnly = $derived(entries.filter((e) => !there.has(e.address)).length);
  const cloudOnly = $derived(cloud.remote.filter((e) => !here.has(e.address)).length);
  const words = ['Too easy to guess', 'Too easy to guess', 'Weak', 'Almost there', 'Strong'];
  const keys = (n: number) => `${n} ${n === 1 ? 'key' : 'keys'}`;

  $effect(() => {
    sync().then(() => {
      if (cloud.signedIn) return load();
    }).catch((e) => (listErr = String(e)));
  });
  $effect(() => {
    if (cloud.loaded) listErr = '';
  });
  // The server ended the session: straight to sign-in, with the username filled in.
  $effect(() => {
    if (cloud.ended && cloud.signedIn === false && mode === 'intro') {
      clearFields();
      panel = '';
      mode = 'signin';
      name = cloud.ended;
    }
  });
  $effect(() => {
    const p = password;
    if (!setting) return;
    let live = true;
    strength = { score: 0, ok: false, hint: '' };
    // Rated beside the username, which is public: a password made from it is an easy guess.
    engine.passwordCheck(p, panel === 'password' ? username : name.trim().toLowerCase()).then((s) => live && (strength = s));
    return () => (live = false);
  });

  async function sync() {
    await syncCloud();
    if (!cloud.signedIn) panel = '';
  }
  function clearFields() {
    password = confirm = current = recoveryIn = vaultPw = forgetPw = '';
    agreed = false;
    forgetting = false;
  }
  function clear() {
    clearFields();
    err = note = '';
  }
  function go(m: Mode) {
    if (busy) return;
    mode = m;
    if ((m === 'signin' || m === 'forgot') && !name.trim()) name = cloud.remembered;
    clear();
  }
  // One VanityCloud account per vault: the vault remembers it. Forgetting it is for an account
  // that no longer exists.
  let forgetting = $state(false);
  // A box that just opened at the bottom of the page: scroll all the way down, so it shows with
  // room under it instead of below the bottom of the window.
  const reveal = (node: HTMLElement) => {
    requestAnimationFrame(() => {
      const page = node.closest('.screen');
      page?.scrollTo({ top: page.scrollHeight, behavior: 'smooth' });
    });
  };
  const forget = () =>
    run('form', async () => {
      await engine.backupForget(forgetPw);
      clearFields();
      await sync();
      cloud.ended = '';
      mode = 'intro';
      name = '';
      note = 'Forgotten on this PC. You can make a new VanityCloud account. If the old one still exists, it deletes itself after 24 months without a sign-in.';
    });
  function open(p: typeof panel) {
    panel = panel === p ? '' : p;
    clear();
  }
  /** Runs one action at a time. If it fails because the session ended, the screen falls back to sign-in. */
  async function run(what: string, fn: () => Promise<void>) {
    if (busy) return;
    busy = what;
    err = note = '';
    try {
      await fn();
    } catch (e) {
      err = String(e);
      await sync().catch(() => {});
    } finally {
      busy = '';
    }
  }

  const create = () =>
    run('form', async () => {
      const username = name.trim().toLowerCase();
      // Handed straight to its own full-window step (SaveKey), which stays whatever this screen does.
      newKey.value = await engine.backupRegister(name, password, vaultPw);
      newKey.username = username;
      await entered();
    });
  const enter = () =>
    run('form', async () => {
      if (mode === 'forgot') await engine.backupRecover(name, recoveryIn, password, vaultPw);
      else {
        const username = name.trim().toLowerCase();
        const unshown = await engine.backupLogin(name, password, vaultPw);
        if (unshown) ((newKey.username = username), (newKey.value = unshown));
      }
      await entered();
    });
  async function entered() {
    // Synced first, so a session that had ended is cleared before the screen leaves sign-in.
    await sync();
    mode = 'intro';
    clear();
    await load();
  }
  const changePassword = () =>
    run('form', async () => {
      await engine.backupPassword(current, password);
      open('');
      note = 'Password changed. Other PCs signed in to this backup have been signed out.';
    });
  const deleteAccount = () =>
    run('form', async () => {
      await engine.backupDeleteAccount(current);
      clear();
      // On purpose, so not a session that ended: that would lead to the sign-in form.
      cloud.signedIn = false;
      await sync();
      cloud.ended = '';
      note = 'The backup account and everything in it has been deleted from the VanityCloud server.';
    });
  const signOut = () =>
    run('out', async () => {
      open('');
      await engine.backupLogout();
      cloud.signedIn = false;
      await sync();
      cloud.ended = '';
    });
  const onEnter = (fn: () => void, ok: boolean) => (e: KeyboardEvent) => e.key === 'Enter' && ok && fn();
</script>

{#snippet forgetBox()}
  {#if forgetting}
    <div class="box forget" use:reveal>
      <b>Forget the account {cloud.remembered} on this PC?</b> This only makes this PC stop remembering it. It does not delete the account: deleting
      takes signing in. If the account still exists, its keys stay in VanityCloud, locked, and the account deletes itself after 24 months without a
      sign-in. Use this when the account is already gone, or you can't get into it any more and want to start a new one.
      <div class="row">
        <input class="in pw" type="password" bind:value={forgetPw} placeholder="Vault password" use:focus onkeydown={onEnter(forget, !!forgetPw)} />
        <button class="btn sm danger" disabled={!forgetPw || !!busy} onclick={forget}>Forget it</button>
        <button class="btn sm" disabled={!!busy} onclick={() => ((forgetting = false), (forgetPw = ''))}>Keep it</button>
      </div>
    </div>
  {/if}
{/snippet}

{#snippet newPassword(placeholder: string)}
  <input class="in" type="password" bind:value={password} {placeholder} />
  <div class="meter" data-score={strength.score}>{#each [1, 2, 3, 4] as n}<i class:lit={strength.score >= n}></i>{/each}</div>
  <div class="hint">
    {#if password}{words[strength.score]}. {strength.ok ? '' : strength.hint || 'A few unrelated words work well.'}{:else}A few unrelated words
      work well, for example four random words.{/if}
  </div>
  <input class="in" type="password" bind:value={confirm} placeholder="Type it again" />
  {#if confirm && confirm !== password}<div class="hint bad" role="alert">The two don't match yet.</div>{/if}
{/snippet}

<div class="screen">
  {#if signedIn === null}
    <div class="label">Backup</div>
  {:else if !signedIn && mode === 'intro'}
    <div class="label">Backup &middot; optional &middot; free</div>
    <h1>A backup <em class="s">we</em> can't open.</h1>
    <p class="lead">
      Keep a spare copy of your keys online, in case this PC dies. The app locks them with your VanityCloud password before they leave this PC.
    </p>
    <div class="steps">
      <div>
        <!-- A PC with a password being typed. -->
        <svg viewBox="0 0 200 100" aria-hidden="true">
          <defs>
            <linearGradient id="bkg" x1="40" x2="160" y1="0" y2="0" gradientUnits="userSpaceOnUse">
              <stop stop-color="#9945ff" /><stop offset=".5" stop-color="#19d3f3" /><stop offset="1" stop-color="#14f195" />
            </linearGradient>
          </defs>
          <rect class="body" x="40" y="6" width="120" height="70" rx="9" />
          <path class="wire" d="M100 76V89M74 90H126" />
          <rect class="lit" x="54" y="30" width="92" height="24" rx="12" />
          {#each [0, 1, 2, 3, 4, 5] as i}<circle class="dot" cx={70 + i * 12} cy="42" r="3.2" style="--i:{i}" />{/each}
        </svg>
        <span class="label">On your PC</span><b>Your password</b>Never sent anywhere.
      </div>
      <div>
        <!-- A key travelling into a padlock. -->
        <svg viewBox="0 0 200 100" aria-hidden="true">
          <circle class="key" cx="40" cy="50" r="11" />
          <path class="key" d="M51 50H86M72 50V59M80 50V56" />
          <path class="wire" d="M94 50H128" />
          <path class="pulse" d="M94 50H128" />
          <path class="shackle" d="M140 46V35a12 12 0 0 1 24 0V46" />
          <rect class="lit glow" x="132" y="46" width="40" height="32" rx="7" />
          <path class="hole" d="M152 58v8" />
        </svg>
        <span class="label">On your PC</span><b>Keys get locked</b>With a key only you can open.
      </div>
      <div>
        <!-- A cloud holding a locked box, with locked data arriving from below. -->
        <svg viewBox="0 0 200 100" aria-hidden="true">
          <path class="body" d="M58 80H146A20 20 0 0 0 150 41A30 30 0 0 0 94 28A24 24 0 0 0 54 42A19.5 19.5 0 0 0 58 80Z" />
          <path class="wire" d="M100 80V100" />
          <path class="pulse up" d="M100 100V80" />
          <path class="shackle" d="M92 50V45a8 8 0 0 1 16 0V50" />
          <rect class="lit" x="84" y="50" width="32" height="22" rx="5" />
          <path class="hole" d="M100 58v6" />
        </svg>
        <span class="label">On VanityCloud</span><b>A locked box</b>Unreadable to us.
      </div>
    </div>
    <div class="see">
      <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12Z" /><circle cx="12" cy="12" r="3" /></svg>
      <p>Each time the app sends data to the VanityCloud server, a window first shows you the exact message, byte for byte. Nothing leaves this PC until you click Send. Only fetching your locked boxes and signing out skip it: they send no data, just your session pass.</p>
    </div>
    {#if note}<div class="hint good">{note}</div>{/if}
    {#if err || listErr}<div class="hint bad" role="alert">{err || listErr}</div>{/if}
    {#if cloud.remembered}
      <div class="row top">
        <button class="btn pri" disabled={!!busy} onclick={() => go('signin')}>Sign in as {cloud.remembered}</button>
        <button class="btn" disabled={!!busy} onclick={() => go('forgot')}>Forgot the password?</button>
      </div>
      <p class="known">
        This vault already has a VanityCloud account, so a new one can't be made here. <button class="link inline" disabled={!!busy} onclick={() => (forgetting = true)}
          >Forgot both the password and your VanityCloud recovery key?</button
        >
      </p>
      {@render forgetBox()}
    {:else}
      <div class="row top">
        <button class="btn pri" onclick={() => go('create')}>Create a backup account</button>
        <button class="btn" onclick={() => go('signin')}>I already have one</button>
      </div>
    {/if}
  {:else if !signedIn}
    <div class="form">
      {#if mode === 'create'}
        <div class="label">Backup &middot; step 1 of 2</div>
        <h1>A name and a password for your <em class="s">backup.</em></h1>
        <p class="lead">Select a username: at least 6 characters, and not your email or real name. We don't want to know who you are. Your VanityCloud password locks your keys before they are sent, so it is never sent itself. It's separate from your vault password.</p>
      {:else if mode === 'signin'}
        <div class="label">Backup</div>
        <h1>Sign in to your <em class="s">backup.</em></h1>
        {#if cloud.ended}
          <p class="lead">
            You're signed out of VanityCloud: locking the vault signs the backup out, and so do 12 hours without use and a new password. Nothing was lost. Sign in again to back up and restore keys. Until then, new finds
            stay in the vault on this PC.
          </p>
        {:else}
          <p class="lead">Your keys are fetched as locked boxes and opened on this PC.</p>
        {/if}
      {:else}
        <div class="label">Backup &middot; recovery</div>
        <h1>Get back in with your recovery <em class="s">key.</em></h1>
        <p class="lead">Type the VanityCloud recovery key you saved when you made the account, then choose a new VanityCloud password.</p>
      {/if}

      <!-- The cursor goes to the first field still to fill in: the password, when the username is already there. -->
      <input class="in" bind:value={name} placeholder="Username" spellcheck="false" autocomplete="off" maxlength="32" use:focusIf={!name.trim()} />
      {#if mode === 'forgot'}
        <span class="kt cloud fld">VanityCloud recovery key</span>
        <input
          class="in mono"
          bind:value={recoveryIn}
          placeholder="XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX"
          spellcheck="false"
          autocomplete="off"
          oncopy={(e) => e.preventDefault()}
          oncut={(e) => e.preventDefault()}
          use:focusIf={!!name.trim()}
        />
      {/if}
      {#if mode === 'signin'}
        <input class="in" type="password" bind:value={password} placeholder="VanityCloud password" use:focusIf={!!name.trim()} onkeydown={onEnter(enter, canSignIn)} />
      {:else}
        {@render newPassword(mode === 'forgot' ? 'New VanityCloud password' : 'VanityCloud password')}
      {/if}
      {#if tying}
        <span class="kt vault fld">Vault password</span>
        <input class="in" type="password" bind:value={vaultPw} placeholder="Vault password" onkeydown={onEnter(enter, mode === 'signin' && canSignIn)} />
        <div class="hint">Only the owner of this vault decides which account it backs up to, so this step asks for your vault password.</div>
      {/if}
      {#if mode === 'create'}
        <label class="tick">
          <input type="checkbox" bind:checked={agreed} />
          <span>I understand that nobody can reset this password. If I lose it and the VanityCloud recovery key, the backup stays locked for good.</span>
        </label>
        <div class="hint">Sign in at least once every 24 months. An account nobody signs in to for that long is deleted, with the keys in it. The vault on your PC is never touched.</div>
      {/if}

      {#if err || listErr}<div class="hint bad" role="alert">{err || listErr}</div>{/if}

      {#if mode === 'create'}
        <button class="btn pri" disabled={!name.trim() || !fresh || !agreed || !vaultPw || !!busy} onclick={create}>
          {#if busy}Creating<span class="dots"></span>{:else}Create account{/if}
        </button>
        <button class="link" disabled={!!busy} onclick={() => go('signin')}>I already have an account</button>
        <p class="known">One VanityCloud account per vault: this PC remembers it, so you're steered back to it if you ever forget it.</p>
      {:else if mode === 'signin'}
        <button class="btn pri" disabled={!canSignIn} onclick={enter}>
          {#if busy}Signing in<span class="dots"></span>{:else}Sign in{/if}
        </button>
        <button class="link" disabled={!!busy} onclick={() => go('forgot')}>Forgot the password? Use your VanityCloud recovery key</button>
        {#if cloud.remembered}
          <button class="link" disabled={!!busy} onclick={() => (forgetting = true)}>Forgot both the password and your VanityCloud recovery key?</button>
        {:else}
          <button class="link" disabled={!!busy} onclick={() => go('create')}>Create an account instead</button>
        {/if}
      {:else}
        <button class="btn pri" disabled={!name.trim() || !recoveryIn.trim() || !fresh || (tying && !vaultPw) || !!busy} onclick={enter}>
          {#if busy}Setting it<span class="dots"></span>{:else}Set new password{/if}
        </button>
        <button class="link" disabled={!!busy} onclick={() => go('signin')}>Back to sign in</button>
      {/if}
    </div>
    <!-- Outside the narrow form, so the box is as wide as on the other screens. -->
    {#if mode === 'signin' && cloud.remembered}{@render forgetBox()}{/if}
  {:else}
    <div class="label">Backup &middot; signed in as {username}</div>
    <h1>Your spare <em class="s">copy.</em></h1>
    <p class="lead">Locked on this PC, stored online. Back up, restore and remove keys in the Vault, where each key shows where it is kept. Every sign-in keeps the account for another 24 months.</p>

    <div class="tiles">
      <div><span class="label">On this PC</span><b>{entries.length}</b></div>
      <div><span class="label">In VanityCloud</span><b>{cloud.loaded ? cloud.remote.length : '...'}</b></div>
      <div class:warn={cloud.loaded && pcOnly > 0}><span class="label">This PC only</span><b>{cloud.loaded ? pcOnly : '...'}</b></div>
    </div>

    <div class="row top">
      <button class="btn pri" onclick={onOpenVault}>{cloud.loaded && (pcOnly || cloudOnly) ? 'Back up or restore in the Vault' : 'Open the Vault'}</button>
      {#if cloud.loaded && !pcOnly && !cloudOnly}
        <span class="calm mono">{entries.length ? '✓ everything on this PC is also in VanityCloud' : 'nothing to back up yet'}</span>
      {/if}
    </div>
    {#if note}<div class="hint good">{note}</div>{/if}
    {#if err}<div class="hint bad" role="alert">{err}</div>{/if}
    {#if listErr}<div class="hint bad" role="alert">{listErr}</div>{/if}
    {#if cloud.autoErr}<div class="hint bad" role="alert">{cloud.autoErr}</div>{/if}
    <label class="tick auto">
      <input type="checkbox" checked={auto} onchange={(e) => setAuto(e.currentTarget)} />
      <span>Back up missing keys automatically <em>Every key in the vault that VanityCloud lacks, older ones included, but not keys you removed from VanityCloud here. Each upload still shows the Send window first, unless you've chosen to stop showing it.</em></span>
    </label>
    {#if autoError}<div class="hint bad" role="alert">{autoError}</div>{/if}
    {#if cloud.unreadable}
      <div class="box">
        <b>{cloud.unreadable} {cloud.unreadable === 1 ? 'box' : 'boxes'} in the backup could not be opened.</b> They were not made by this account's key or were
        changed on the VanityCloud server, so the app ignores them.
      </div>
    {/if}

    <div class="account">
      <div class="label">Account</div>
      <div class="row">
        <button class="btn sm" disabled={!!busy} onclick={() => open('password')}>Change password</button>
        <button class="btn sm" disabled={!!busy} onclick={() => open('recovery')}>New recovery key</button>
        <button class="btn sm" disabled={!!busy} onclick={signOut}>Sign out</button>
        <button class="btn sm danger" disabled={!!busy} onclick={() => open('delete')}>Delete account</button>
      </div>
      {#if panel === 'password'}
        <div class="form inset">
          <input class="in" type="password" bind:value={current} placeholder="Current VanityCloud password" use:focus />
          {@render newPassword('New VanityCloud password')}
          <button class="btn pri" disabled={!current || !fresh || !!busy} onclick={changePassword}>
            {#if busy === 'form'}Changing<span class="dots"></span>{:else}Change password{/if}
          </button>
        </div>
      {/if}
    </div>
  {/if}
</div>

{#if panel === 'recovery'}<NewRecovery kind="cloud" {username} onClose={() => (open(''), sync())} />{/if}
{#if panel === 'delete'}
  <div class="veil">
    <div class="sheet" role="dialog" aria-modal="true" use:trap aria-labelledby="del-t">
      <div class="label bad">Delete backup account</div>
      <h2 id="del-t">Delete your VanityCloud backup?</h2>
      <p>
        This deletes the account <b>{username}</b> and every locked box in it from the VanityCloud server. It can't be undone. The keys in the vault on
        this PC stay where they are.
      </p>
      {#if cloudOnly}
        <div class="box">
          <b>{keys(cloudOnly)} {cloudOnly === 1 ? 'is' : 'are'} only in VanityCloud</b> and would be gone for good, with anything held by
          {cloudOnly === 1 ? 'that address' : 'those addresses'}. Restore {cloudOnly === 1 ? 'it' : 'them'} to this PC first.
        </div>
      {/if}
      <input class="in" type="password" bind:value={current} placeholder="VanityCloud password" use:focus onkeydown={onEnter(deleteAccount, !!current && !busy)} />
      {#if err}<div class="hint bad" role="alert">{err}</div>{/if}
      <div class="row end">
        <button class="btn" disabled={!!busy} onclick={() => open('')}>Keep it</button>
        <button class="btn danger" disabled={!current || !!busy} onclick={deleteAccount}>
          {#if busy === 'form'}Deleting<span class="dots"></span>{:else}Delete for good{/if}
        </button>
      </div>
    </div>
  </div>
{/if}

<svelte:window onkeydown={(e) => e.key === 'Escape' && panel === 'delete' && !busy && open('')} />

<style>
  .see {
    display: flex;
    align-items: flex-start;
    gap: 14px;
    max-width: 860px;
    margin-top: 14px;
    padding: 14px 18px;
    border: 1px solid rgb(20 241 149 / 0.25);
    border-radius: 14px;
    background: rgb(20 241 149 / 0.04);
  }
  .see svg {
    flex: none;
    width: 20px;
    height: 20px;
    margin-top: 1px;
    fill: none;
    stroke: var(--green);
    stroke-width: 1.8;
  }
  .see p {
    margin: 0;
    color: var(--mute);
    font-size: 14px;
  }
  h1 {
    margin-top: 14px;
  }
  .steps,
  .tiles {
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 10px;
    margin-top: 30px;
    max-width: 860px;
  }
  .steps div,
  .tiles div {
    border: 1px solid var(--line);
    border-radius: 14px;
    padding: 16px 18px;
    background: var(--ink2);
    color: var(--mute);
    font-size: 14px;
  }
  /* The drawings in the three cards, in the same line style as the CPU and GPU on the hunt screen. */
  .steps svg {
    display: block;
    height: 96px;
    margin: 4px auto 16px;
    overflow: visible;
  }
  .steps .body {
    fill: var(--ink3);
    stroke: rgba(255, 255, 255, 0.16);
  }
  .steps .wire {
    fill: none;
    stroke: rgba(255, 255, 255, 0.16);
    stroke-linecap: round;
  }
  .steps .lit {
    fill: #101216;
    stroke: url(#bkg);
    stroke-width: 1.2;
  }
  .steps .glow {
    animation: lockglow 2.2s ease-in-out infinite;
  }
  .steps .key,
  .steps .shackle {
    fill: none;
    stroke: rgba(255, 255, 255, 0.4);
    stroke-width: 2.4;
    stroke-linecap: round;
  }
  .steps .hole {
    stroke: var(--green);
    stroke-width: 3;
    stroke-linecap: round;
  }
  /* The password dots appear one by one, as if typed. */
  .steps .dot {
    fill: var(--green);
    opacity: 0.12;
    animation: typed 3.4s infinite;
    animation-delay: calc(var(--i) * 0.24s);
  }
  .steps .pulse {
    fill: none;
    stroke: var(--green);
    stroke-width: 1.8;
    stroke-linecap: round;
    stroke-dasharray: 7 60;
    stroke-dashoffset: 7;
    animation: travel 1.3s linear infinite;
  }
  .steps .pulse.up {
    stroke: var(--violet);
    animation-duration: 1.1s;
  }
  @keyframes typed {
    10%,
    78% {
      opacity: 1;
    }
    92%,
    100% {
      opacity: 0.12;
    }
  }
  @keyframes travel {
    to {
      stroke-dashoffset: -60;
    }
  }
  @keyframes lockglow {
    50% {
      filter: drop-shadow(0 0 7px rgba(20, 241, 149, 0.7));
    }
  }
  .steps b {
    display: block;
    color: var(--text);
    font-weight: 500;
    font-size: 16px;
    margin: 8px 0 2px;
  }
  .tiles b {
    display: block;
    color: var(--text);
    font-weight: 500;
    font-size: 30px;
    letter-spacing: -0.04em;
    margin-top: 6px;
    font-variant-numeric: tabular-nums;
  }
  .tiles .warn {
    border-color: rgba(245, 184, 61, 0.45);
  }
  .form {
    width: min(560px, 100%);
    display: flex;
    flex-direction: column;
    align-items: flex-start;
  }
  .form .btn {
    margin-top: 24px;
    min-width: 190px;
  }
  .form.inset {
    margin-top: 6px;
  }
  .tick {
    align-items: flex-start;
    color: var(--mute);
  }
  .tick input {
    flex: none;
    margin-top: 2px;
  }
  .row {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 10px;
    margin-top: 12px;
  }
  .row.top {
    margin-top: 26px;
    min-height: 46px;
  }
  .calm {
    font-size: 12.5px;
    color: var(--green);
  }
  .hint.good {
    color: var(--green);
  }
  .tick.auto {
    align-items: flex-start;
    margin-top: 20px;
  }
  .tick.auto input {
    margin-top: 2px;
  }
  .tick.auto em {
    display: block;
    font-style: normal;
    font-size: 13px;
    color: var(--mute);
  }
  .box {
    margin-top: 14px;
    max-width: 920px;
    padding: 14px 16px;
    border: 1px dashed rgba(255, 93, 93, 0.4);
    border-radius: 12px;
    font-size: 13.5px;
    color: var(--mute);
  }
  .box b {
    color: var(--text);
    font-weight: 500;
  }
  .danger {
    border-color: rgba(255, 93, 93, 0.6);
    color: var(--red);
  }
  .box.forget {
    margin-bottom: 16px;
  }
  .known {
    margin: 14px 0 0;
    max-width: 640px;
    color: var(--mute);
    font-size: 13.5px;
  }
  .link.inline {
    display: inline;
    margin: 0;
    padding: 0;
  }
  .account {
    margin-top: 40px;
    padding-top: 22px;
    border-top: 1px solid var(--line);
    max-width: 920px;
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
</style>
