// Puts the cursor into a field the moment it appears: `<input use:focus />`. For a password box
// that opens because the user asked for something that needs the password, so they can type at once.
export function focus(el: HTMLElement) {
  el.focus();
}

/** The same, only when `on`: for a form whose first field may already be filled in. */
export function focusIf(el: HTMLElement, on: boolean) {
  if (on) el.focus();
}
