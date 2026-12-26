// The hero: Mac ⇄ server as a wire with packets on it.
// Meaning, not decoration: packet rate and speed grow with log(real throughput) measured on the
// Mac's utun interface; wire colour = handshake health; dashed red = tunnel down.
// With prefers-reduced-motion the packets stand still, spaced by throughput, so it still informs.

const css = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();

export function startLink(canvas, getView) {
  const ctx = canvas.getContext("2d");
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  const packets = [];
  let acc = 0, last = performance.now(), W = 0, H = 0;

  function resize() {
    const r = canvas.getBoundingClientRect(), dpr = devicePixelRatio || 1;
    W = r.width; H = r.height;
    canvas.width = Math.round(W * dpr); canvas.height = Math.round(H * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }
  new ResizeObserver(resize).observe(canvas);
  resize();

  const x0 = () => 200, x1 = () => W - 200, y = () => H / 2;
  const P = (t) => x0() + t * (x1() - x0());

  function frame(now) {
    const dt = Math.min(0.1, (now - last) / 1000); last = now;
    const v = getView();                       // { up, health: ok|warn|bad|idle, down, upl }
    const col = css(v.health === "idle" ? "--fg-faint" : `--${v.health}`);
    const faint = css("--fg-muted");
    ctx.clearRect(0, 0, W, H);

    ctx.strokeStyle = col; ctx.lineWidth = 2;
    ctx.globalAlpha = v.up ? 0.4 : 0.7;
    ctx.setLineDash(v.up ? [] : [6, 6]);
    ctx.beginPath(); ctx.moveTo(x0(), y()); ctx.lineTo(x1(), y()); ctx.stroke();
    ctx.setLineDash([]); ctx.globalAlpha = 1;

    const total = v.down + v.upl;
    if (v.up && total > 0) {
      if (reduced.matches) {
        packets.length = 0;
        const n = Math.round(4 + 8 * Math.log1p(total));
        for (let i = 1; i < n; i++) dot(P(i / n), i % 3 === 0 ? faint : col, i % 3 !== 0);
      } else {
        acc += (2 + 6 * Math.log1p(total)) * dt;            // packets per second
        while (acc >= 1) {
          acc--;
          const down = Math.random() < v.down / (total || 1);
          packets.push({ t: down ? 1 : 0, dir: down ? -1 : 1, down });   // download flows server → Mac
        }
        const speed = 0.18 + 0.12 * Math.log1p(total);       // wire lengths per second
        for (let i = packets.length - 1; i >= 0; i--) {
          const p = packets[i];
          p.t += p.dir * speed * dt;
          if (p.t < 0 || p.t > 1) { packets.splice(i, 1); continue; }
          dot(P(p.t), p.down ? col : faint, p.down);
        }
      }
    } else packets.length = 0;

    for (const t of [0, 1]) { ctx.fillStyle = col; ctx.beginPath(); ctx.arc(P(t), y(), 5, 0, 7); ctx.fill(); }
    requestAnimationFrame(frame);           // browsers pause rAF in hidden tabs: no hidden cost
  }
  function dot(x, color, big) { ctx.fillStyle = color; ctx.beginPath(); ctx.arc(x, y(), big ? 2.6 : 1.8, 0, 7); ctx.fill(); }
  requestAnimationFrame(frame);
}
