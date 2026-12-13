import '@fontsource-variable/geist';
import '@fontsource-variable/geist-mono';
import '@fontsource/instrument-serif/400-italic.css';
import './app.css';
import { mount } from 'svelte';
import App from './App.svelte';

// The webview's own right-click menu (reload, inspect, print) has no place in the app.
// It stays in typing fields, so paste with the mouse still works.
// A reload would throw away what is on screen once only, such as a recovery key that was just made.
window.addEventListener('keydown', (e) => {
  if (e.key === 'F5' || ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'r')) e.preventDefault();
});
window.addEventListener('contextmenu', (e) => {
  if (!(e.target as Element).closest?.('input, textarea')) e.preventDefault();
});

export default mount(App, { target: document.getElementById('app')! });
