// ⌘K command palette: keyboard-first access to every action.
// ARIA combobox pattern: the input owns a listbox; arrows move aria-activedescendant, Enter runs.
// Matching: every typed word must appear in the label (any order: "ag pause" finds "AdGuard: pause…").
// With an empty query, the last few commands I ran come first.

let open = null;
const RECENT = "vpnpanel-recent";
const recent = () => { try { return JSON.parse(localStorage.getItem(RECENT) || "[]"); } catch { return []; } };
function remember(label) {
  try { localStorage.setItem(RECENT, JSON.stringify([label, ...recent().filter((l) => l !== label)].slice(0, 5))); } catch {}
}
/** A query word matches a label if it's a substring ("pause"), or its letters appear in order inside
 *  one word of the label ("ag" → "adguard", "upg" → "upgrade"). Substring hits rank first. */
const subseq = (w, x) => { let i = 0; for (const ch of x) if (ch === w[i]) i++; return i === w.length; };
function score(c, words) {
  const l = `${c.label} ${c.tier || ""}`.toLowerCase(), parts = l.split(/[^a-z0-9]+/);
  let s = 0;
  for (const w of words) {
    if (l.includes(w)) s += 2;
    else if (parts.some((x) => x.startsWith(w[0]) && subseq(w, x))) s += 1;
    else return 0;
  }
  return s;
}
function match(cmds, q) {
  const words = q.toLowerCase().split(/\s+/).filter(Boolean);
  if (words.length)
    return cmds.map((c, i) => [c, score(c, words), i]).filter((x) => x[1]).sort((a, b) => b[1] - a[1] || a[2] - b[2]).map(([c]) => c);
  const r = recent();
  const rank = (c) => { const i = r.indexOf(c.label); return i < 0 ? 99 : i; };
  return cmds.map((c, i) => [c, i]).sort((a, b) => rank(a[0]) - rank(b[0]) || a[1] - b[1]).map(([c]) => ({ ...c, recent: rank(c) < 99 }));
}

export function togglePalette(getCommands) {
  if (open) return close();
  const root = document.getElementById("palette-root");
  const prevFocus = document.activeElement;
  const wrap = document.createElement("div");
  wrap.className = "cmdk";
  wrap.innerHTML = `<div class="cmdk-box" role="dialog" aria-modal="true" aria-label="Command palette">
      <input class="cmdk-in" role="combobox" aria-expanded="true" aria-controls="cmdk-list" aria-autocomplete="list"
             placeholder="Type a command…" autocomplete="off" spellcheck="false">
      <ul class="cmdk-list" id="cmdk-list" role="listbox"></ul></div>`;
  root.appendChild(wrap);
  const input = wrap.querySelector("input"), list = wrap.querySelector("ul");
  let items = [], sel = 0;

  function render() {
    items = match(getCommands(), input.value.trim());
    sel = Math.min(sel, Math.max(0, items.length - 1));
    list.innerHTML = "";
    if (!items.length) { list.innerHTML = `<li class="cmdk-empty" role="presentation">No matching command</li>`; input.removeAttribute("aria-activedescendant"); return; }
    items.forEach((c, i) => {
      const li = document.createElement("li");
      li.id = `cmdk-${i}`; li.setAttribute("role", "option"); li.setAttribute("aria-selected", String(i === sel));
      li.innerHTML = `<span class="lab"></span><span class="meta"><kbd></kbd><span class="tier"></span></span>`;
      li.querySelector(".lab").textContent = c.label;
      li.querySelector("kbd").textContent = c.keys || "";
      li.querySelector("kbd").hidden = !c.keys;
      li.querySelector(".tier").textContent = c.recent ? "recent" : c.tier || "";
      li.addEventListener("mousemove", () => { if (sel !== i) { sel = i; render(); } });
      li.addEventListener("click", () => run(i));
      list.appendChild(li);
    });
    input.setAttribute("aria-activedescendant", `cmdk-${sel}`);
    list.children[sel]?.scrollIntoView({ block: "nearest" });
  }
  function run(i) { const c = items[i]; if (!c) return; close(); remember(c.label); c.run(); }

  input.addEventListener("input", () => { sel = 0; render(); });
  input.addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown") { e.preventDefault(); sel = (sel + 1) % Math.max(1, items.length); render(); }
    else if (e.key === "ArrowUp") { e.preventDefault(); sel = (sel - 1 + items.length) % Math.max(1, items.length); render(); }
    else if (e.key === "Enter") { e.preventDefault(); run(sel); }
    else if (e.key === "Escape") { e.preventDefault(); close(); }
    else if (e.key === "Tab") e.preventDefault();          // keep focus inside the dialog
  });
  wrap.addEventListener("mousedown", (e) => { if (e.target === wrap) close(); });
  open = { wrap, prevFocus };
  render();
  input.focus();
}

function close() {
  if (!open) return;
  open.wrap.remove();
  open.prevFocus?.focus?.();
  open = null;
}

export const paletteOpen = () => open !== null;
