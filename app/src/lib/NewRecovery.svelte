<script lang="ts">
  // "Make a new recovery key", for the vault or for VanityCloud: asks for the password that goes
  // with it, and hands the new key to its own full-window step (SaveKey).
  import { engine } from './engine';
  import { newKey } from './cloud.svelte';
  import { focus, trap } from './focus';

  let { kind, username = '', onClose }: { kind: 'vault' | 'cloud'; username?: string; onClose: () => void } = $props();

  let password = $state('');
  let busy = $state(false);
  let err = $state('');
  const name = $derived(kind === 'vault' ? 'vault' : 'VanityCloud');

  async function make() {
    if (!password || busy) return;
    busy = true;
    err = '';
    try {
      const value = await (kind === 'vault' ? engine.renewRecovery(password) : engine.backupRenewRecovery(password));
      Object.assign(newKey, { kind, username, renewed: true, value });
      onClose();
    } catch (e) {
      err = String(e);
      busy = false;
    }
  }
</script>

<svelte:window onkeydown={(e) => e.key === 'Escape' && !busy && onClose()} />

<div class="veil">
  <div class="sheet" role="dialog" aria-modal="true" use:trap aria-labelledby="renew-t">
    <span class="kt {kind}">{kind === 'vault' ? 'Vault' : 'VanityCloud'} recovery key</span>
    <h2 id="renew-t">Make a new {name} recovery key?</h2>
    <p>For when the old one is lost, or someone else may have seen it. The new key is shown once.</p>
    <p>
      {#if kind === 'vault'}
        The old key will no longer open this vault, but it still opens any copy of the vault file made before now. Keep it if you may need such a
        copy. If someone else may have both, make a new vault and move your funds to fresh keys.
      {:else}
        The old key stops working right away. Your password and the keys in your backup stay as they are.
      {/if}
    </p>
    <input class="in" type="password" bind:value={password} placeholder="{kind === 'vault' ? 'Vault' : 'VanityCloud'} password" use:focus onkeydown={(e) => e.key === 'Enter' && make()} />
    {#if err}<div class="hint bad" role="alert">{err}</div>{/if}
    <div class="acts">
      <button class="btn" disabled={busy} onclick={onClose}>{err.includes('may have stopped working') ? 'Close' : 'Keep the old one'}</button>
      <button class="btn pri" disabled={!password || busy} onclick={make}>{#if busy}Making it<span class="dots"></span>{:else}Make a new key{/if}</button>
    </div>
  </div>
</div>

<style>
  .acts {
    display: flex;
    flex-wrap: wrap;
    justify-content: flex-end;
    gap: 10px;
    margin-top: 20px;
  }
</style>
