// Small per-PC preferences, kept in the window's own storage. Nothing secret goes here.
const AUTO = 'vv.autoBackup';
const SORT = 'vv.vaultSort';
const GPU = 'vv.gpuProfile';

export type VaultSort = 'newest' | 'longest' | 'az';
export type GpuProfile = 'desktop' | 'maximum';

function read(key: string): string | null {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}
function write(key: string, value: string) {
  try {
    localStorage.setItem(key, value);
  } catch {
    // storage unavailable: the setting just isn't remembered
  }
}

export const prefs = {
  /** Use shorter GPU batches unless the user chose Maximum on this PC. */
  get gpuProfile(): GpuProfile {
    return read(GPU) === 'maximum' ? 'maximum' : 'desktop';
  },
  set gpuProfile(profile: GpuProfile) {
    write(GPU, profile);
  },
  /** Back up new finds to VanityCloud by themselves, while signed in. Off unless chosen. */
  get autoBackup() {
    return read(AUTO) === '1';
  },
  set autoBackup(on: boolean) {
    write(AUTO, on ? '1' : '0');
  },
  /** The order the vault lists its keys in. Newest first unless chosen. */
  get vaultSort(): VaultSort {
    const v = read(SORT);
    return v === 'longest' || v === 'az' ? v : 'newest';
  },
  set vaultSort(order: VaultSort) {
    write(SORT, order);
  },
};
