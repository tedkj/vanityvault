<script lang="ts">
  // A recovery key that was just made: VanityCloud's with a new account, or one that replaces an
  // old key (`NewRecovery`). It is shown this one time only,
  // so it takes the whole window until the user says it is saved: no tab, lock or stray click can
  // take it away. The key itself lives in `newKey` (cloud.svelte.ts), outside any screen.
  import { engine } from './engine';
  import { newKey } from './cloud.svelte';
  import { trap } from './focus';
  import KeyCard from './KeyCard.svelte';

  let saved = $state(false);
  const name = $derived(newKey.kind === 'vault' ? 'vault' : 'VanityCloud');

  // The idle lock waits as long as the key is up, and closing the window asks first.
  $effect(() => {
    engine.keyOnScreen(true);
    engine.touch();
    const id = setInterval(() => engine.touch(), 60_000);
    return () => (clearInterval(id), engine.keyOnScreen(false));
  });
  function done() {
    Object.assign(newKey, { value: '', username: '', kind: 'cloud', renewed: false });
  }
</script>

<div class="veil whole">
  <div class="page" role="dialog" aria-modal="true" aria-labelledby="save-t" use:trap>
    <div class="label">{newKey.renewed ? 'New recovery key' : 'Backup · step 2 of 2'}</div>
    <h1 id="save-t">Your {newKey.renewed ? 'new ' : ''}{name} recovery <em class="s grad">key.</em></h1>
    <p class="lead">
      If you forget your {name} password, this is the only other way in. It's not the same as your {newKey.kind === 'vault' ? 'VanityCloud' : 'vault'} recovery key. It's shown this one
      time only, so print it or write it down. If you lose it, you can make a new one {newKey.kind === 'vault' ? 'in the Vault' : 'in the Backup tab'}, as long as you still know the password.
      {#if newKey.renewed && newKey.kind === 'vault'}
        The old recovery key still opens older copies of the vault file. Keep it safe if you need those copies.
      {:else if newKey.renewed}
        The old recovery key no longer works for this account.
      {/if}
    </p>
    <KeyCard kind={newKey.kind} value={newKey.value} username={newKey.username} />
    <label class="tick"><input type="checkbox" bind:checked={saved} /> I have saved my {newKey.renewed ? 'new ' : ''}{name} recovery key</label>
    <button class="btn pri" disabled={!saved} onclick={done}>Continue</button>
  </div>
</div>

<style>
  .whole {
    background: var(--ink);
    backdrop-filter: none;
    overflow: auto;
  }
  .page {
    width: min(560px, 100%);
    outline: 0;
  }
  .page .label {
    margin-bottom: 14px;
  }
  .btn {
    margin-top: 22px;
  }
</style>
