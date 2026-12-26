// Talking to the local panel server. The token comes from a <meta> tag the server fills in only for
// a signed-in browser; it goes into X-Panel-Token, which cross-origin pages cannot set.
const TOKEN = document.querySelector('meta[name="panel-token"]')?.content ?? "";

/** POST a JSON body to one of our own endpoints; throws Error(detail) on a non-2xx answer. */
export async function post(path, params = {}) {
  const r = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Panel-Token": TOKEN },
    body: JSON.stringify(params),
    credentials: "same-origin",
  });
  let body = {};
  try { body = await r.json(); } catch {}
  if (!r.ok) throw new Error(body.detail || `${r.status} ${r.statusText}`);
  return body;
}

export const action = (name, params = {}) => post(`/api/action/${encodeURIComponent(name)}`, params);
