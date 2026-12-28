// Whether a hunt is running. Only the core's own word starts and ends it: a hunt whose progress
// is late (a slow batch, a busy vault) is still running, and still needs its Stop button.
export const live = $state({ hunt: 0, running: false });

// The current hunt is over. Progress can still be on its way to the window then.
let ended = false;

/** The window is about to ask the core for this hunt. */
export function starting(hunt: number) {
  live.hunt = hunt;
  live.running = ended = false;
}

/** The core started it, or reports progress. Late news about an earlier hunt changes nothing. */
export function confirmed(hunt: number) {
  if (hunt === live.hunt && !ended) live.running = true;
}

/** The core says it is over. False when that was about an earlier hunt. */
export function over(hunt: number): boolean {
  if (hunt !== live.hunt) return false;
  live.running = false;
  ended = true;
  return true;
}
