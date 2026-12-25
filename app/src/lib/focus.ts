// Puts the cursor into a field the moment it appears: `<input use:focus />`. For a password box
// that opens because the user asked for something that needs the password, so they can type at once.
export function focus(el: HTMLElement) {
  el.focus();
}

/** The same, only when `on`: for a form whose first field may already be filled in. */
export function focusIf(el: HTMLElement, on: boolean) {
  if (on) el.focus();
}

/** For a dialog: the keyboard starts inside it, Tab stays inside it, and closing it puts the
 *  keyboard back where it was. */
export function trap(el: HTMLElement) {
  const before = document.activeElement as HTMLElement | null;
  el.tabIndex = -1;
  if (!el.contains(before)) el.focus();
  const onTab = (e: KeyboardEvent) => {
    if (e.key !== 'Tab') return;
    const all = [...el.querySelectorAll<HTMLElement>('button, input, select, textarea, a[href]')].filter(
      (x) => !(x as HTMLButtonElement).disabled && x.offsetParent !== null,
    );
    if (!all.length) return e.preventDefault();
    const [first, last, now] = [all[0], all[all.length - 1], document.activeElement];
    if (e.shiftKey ? now === first || now === el : now === last) {
      e.preventDefault();
      (e.shiftKey ? last : first).focus();
    }
  };
  el.addEventListener('keydown', onTab);
  return {
    destroy() {
      el.removeEventListener('keydown', onTab);
      if (before?.isConnected) before.focus();
    },
  };
}
