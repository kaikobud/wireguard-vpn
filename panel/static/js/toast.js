// Toasts: short status messages, optionally with one action button (Undo). One at a time: a new
// toast replaces the old one, so an Undo button never points at a change that's off screen.
let current = null;

export function toast(msg, { action = null, ms = 2600 } = {}) {
  current?.remove();
  const el = document.createElement("div");
  el.className = "toast";
  el.setAttribute("role", "status");
  const text = document.createElement("span");
  text.textContent = msg;
  el.append(text);
  if (action) {
    const b = document.createElement("button");
    b.className = "mini";
    b.textContent = action.label;
    b.addEventListener("click", () => { el.remove(); action.run(); });
    el.append(b);
  }
  document.body.appendChild(el);
  current = el;
  setTimeout(() => { el.remove(); if (current === el) current = null; }, action ? Math.max(ms, 10000) : ms);
  return el;
}
