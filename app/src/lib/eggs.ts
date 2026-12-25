// The small jokes. They sit behind clicks or show up once, and never say anything untrue about a
// key, the vault or the card.

/** How lucky a find was: its tries against the usual number. */
export function luck(tries: number, usual: number): string {
  if (!(usual > 0) || !(tries > 0)) return '';
  const r = tries / usual;
  const pct = r < 0.001 ? 'under 0.1%' : `${r < 0.095 ? (r * 100).toFixed(1).replace('.0', '') : Math.round(r * 100)}%`;
  if (r < 0.05) return `Found in ${pct} of the usual tries. Buy a lottery ticket.`;
  if (r < 0.6) return `Found in ${pct} of the usual tries. Somebody up there likes you.`;
  if (r < 1.5) return 'Right around the usual number of tries. Fair and square.';
  if (r < 3) return `${r.toFixed(1)}x the usual tries. Stubbornness pays.`;
  return `${r.toFixed(1)}x the usual tries. The universe owes you one.`;
}

/** More keys in one hunt than there are people on Earth. */
export const EARTH = 8.5e9;

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
export const POKES = ['wagmi', 'ngmi', 'hodL', 'gm', 'wenLambo', 'stiLLhunting'];
/** One frame of a word being hunted down: the first `done` letters are in place. */
export const hunted = (word: string, done: number, len = word.length) =>
  word.slice(0, done) + Array.from({ length: Math.max(0, len - done) }, () => B58[(Math.random() * 58) | 0]).join('');
