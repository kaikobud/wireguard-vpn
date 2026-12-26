// Keyboard shortcuts, one table for the key handler, the ? overlay and the palette's hints.
// Single keys only for things that are safe to hit by accident (view, read, focus). Anything that
// changes something (jobs, AdGuard pause/block) goes through ⌘K or a button, never a bare letter.
import { h } from "./cards.js";

/** "G then <key>" jumps to a card (the Gmail/GitHub convention: no modifier, no clash with typing). */
export const GOTO = {
  h: ["health", "Health"], t: ["traffic", "Traffic"], w: ["wireguard", "WireGuard"], u: ["updates", "Updates"],
  v: ["server", "Server"], x: ["security", "Security"], b: ["backup", "Backup"], a: ["adguard", "AdGuard Home"],
  q: ["querylog", "Query log"], s: ["speed", "Speed test"], l: ["alerts", "Alerts"], j: ["jobs", "Jobs"],
};

export const KEYS = [
  ["⌘K", "Command palette: every action, searchable"],
  ["?", "This list"],
  ["E", "Teach me: the why under every card"],
  ["T", "Light / dark theme"],
  ["R", "Refresh server checks (read-only)"],
  ["/", "Search the query log"],
  ["J", "Jump to Jobs"],
  ["G then a letter", "Jump to a card (below)"],
  ["Esc", "Close the palette, a dialog or this list"],
];

/** Palette hint for a "Go to X" command. */
export const gotoKey = (card) => {
  const k = Object.keys(GOTO).find((x) => GOTO[x][0] === card);
  return k ? `G ${k.toUpperCase()}` : "";
};

let dlg = null;
export const keysOpen = () => !!dlg;

export function toggleKeys() {
  if (dlg) { dlg.close(); return; }
  const kb = (t) => t.split(" then ").flatMap((p, i) => (i ? [" then ", h("kbd", {}, p)] : [h("kbd", {}, p)]));
  dlg = h("dialog", { class: "confirm keys", "aria-labelledby": "keys-title" },
    h("header", {}, h("h2", { id: "keys-title" }, "Keyboard")),
    h("table", { class: "keys-t" }, KEYS.map(([k, d]) => h("tr", {}, h("td", {}, kb(k)), h("td", {}, d)))),
    h("div", { class: "lbl" }, "G then …"),
    h("div", { class: "keys-go" }, Object.entries(GOTO).map(([k, [, name]]) => h("span", {}, h("kbd", {}, k.toUpperCase()), ` ${name}`))),
    h("p", { class: "cf-notes" }, "Changes (jobs, AdGuard pause, block) have no single-key shortcut on purpose: use ⌘K or the buttons."),
    h("footer", {}, h("button", { class: "btn ghost", type: "button", onclick: () => dlg.close() }, "Close")));
  dlg.addEventListener("close", () => { dlg.remove(); dlg = null; });
  document.body.append(dlg);
  dlg.showModal();
}
