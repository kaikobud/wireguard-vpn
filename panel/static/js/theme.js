// Classic (non-module) script in <head>: applies the saved theme before first paint, so a light-theme
// user doesn't see a dark flash. Module scripts are deferred and would run too late.
try { const t = localStorage.getItem("vpnpanel-theme"); if (t === "light" || t === "dark") document.documentElement.dataset.theme = t; } catch {}
