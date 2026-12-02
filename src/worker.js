// Resemble Agent Detection for Cloudflare. Runs in front of your site, on your own zone.
//
// It does four things, and never breaks a page: any failure here still returns your page.
//   1. Serves our script and its endpoint from your own domain (/__rad/...), and adds the
//      script tag to your HTML, so you change no site code and no Content-Security-Policy.
//   2. Gives each browser a signed, HttpOnly pass once our script has run on a page this
//      Worker served, carrying RAD-S1's current verdict for the visit.
//   3. On the paths you protect (RAD_PROTECT), when RAD_MODE is "enforce": blocks visits RAD-S1
//      has called agents, blocks requests that declare themselves agents or aren't browsers
//      unless they're verified (Web Bot Auth or a crawler's published addresses), and sends
//      every other request without a pass to a short check page that runs our script.
//   4. Reports page requests that matter (no pass yet, protected, signed, or stopped) after
//      answering them, so "watch" mode shows the effect before you turn anything on.
//
// Variables:   RAD_SITE_KEY (pk_live_...), RAD_MODE (off | watch | enforce, default watch),
//              RAD_PROTECT (comma list: "/login", "/api/*", "POST *"; empty protects nothing),
//              RAD_INJECT ("false" to add the tag yourself), RAD_GATEWAY_URL (optional).
// Secret:      RAD_SITE_SECRET, the site's identity secret from Agent Detection settings.

export const VERSION = "1.1.2";
const GATEWAY = "https://rad.resemble.ai";
const BASE = "/__rad";
const PASS = "__Host-rad_pass";
const NONCE = "__Host-rad_n";
const HELD = new Set(["pending", "human", "unverified", "bounce", "agent"]);
const OUTCOMES = new Set(["human", "unverified", "bounce", "agent"]);
// How long a pass lasts without a new batch. Our script sends batches while the page is in use.
const PASS_TTL_S = { pending: 600, human: 28800, unverified: 7200, bounce: 7200, agent: 86400 };
const NONCE_TTL_S = 600;
const DECIDE_TIMEOUT_MS = 1500;
const DECISION_CACHE_S = 300;
const REQUEST_COOKIE_S = 120;
const MAX_BATCH_BYTES = 512 * 1024;
const KEY_SHAPE = /^pk_[A-Za-z0-9_]{8,120}$/;
const REASON_SHAPE = /^[a-z_]{1,40}$/;
const CONFIG_TIMEOUT_MS = 800;
const CONFIG_TTL_MAX_S = 300;
// When RAD-S1 is slow or failing, stop asking it for a while, so visitors don't keep waiting on it.
const SETTINGS_BACKOFF_S = 30;
const DECIDE_BACKOFF_S = 10;
const SCRIPT_TIMEOUT_MS = 3000;
const RELAY_TIMEOUT_MS = 5000;
const OWN_COOKIES = new Set(["__Host-rad_pass", "__Host-rad_n", "rad_pr"]);

// Only these leave your site. Cookies and auth headers never do.
const HEADERS = [
  "user-agent", "accept", "accept-language", "accept-encoding", "referer",
  "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "sec-ch-ua-platform-version",
  "sec-ch-ua-full-version-list", "sec-ch-ua-arch", "sec-ch-ua-model",
  "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "sec-fetch-user", "sec-purpose", "purpose",
  "signature-agent", "signature-input", "signature",
];
// Files agents read and people don't. Reported even though they aren't pages.
const AGENT_PATHS = new Set(["/llms.txt", "/llms-full.txt", "/robots.txt", "/.well-known/agent-card.json", "/.well-known/ai-plugin.json"]);

const isDocument = (response) => (response.headers.get("content-type") || "").toLowerCase().includes("text/html");
const enc = new TextEncoder();
const b64url = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64url = (text) => Uint8Array.from(atob(text.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
const safeReason = (reason) => (REASON_SHAPE.test(String(reason)) ? String(reason) : "unknown");

export function parseRules(list) {
  return (Array.isArray(list) ? list : String(list || "").split(",")).map((p) => String(p).trim()).filter(Boolean).map((p) => {
    const [a, b] = p.split(/\s+/);
    return b ? { method: a.toUpperCase(), path: b } : { method: null, path: a };
  });
}

const parseHosts = (list) => (Array.isArray(list) ? list : String(list || "").split(",")).map((h) => String(h).trim().toLowerCase()).filter(Boolean);

// The Worker's own variables. Settings from the dashboard, when there are any, replace mode, paths, hostnames and
// tag injection (see settings()), except that RAD_MODE=off here always wins: the customer can switch us off locally.
export function config(env) {
  const mode = ["off", "watch", "enforce"].includes(env.RAD_MODE) ? env.RAD_MODE : "watch";
  const gateway = String(env.RAD_GATEWAY_URL || GATEWAY).replace(/\/$/, "");
  // A key or secret that isn't there or isn't shaped right turns everything off rather than half on.
  const usable = KEY_SHAPE.test(String(env.RAD_SITE_KEY || "")) && String(env.RAD_SITE_SECRET || "").length >= 16 && gateway.startsWith("https://");
  return {
    gateway, key: env.RAD_SITE_KEY, secret: env.RAD_SITE_SECRET,
    mode: usable ? mode : "off", localOff: mode === "off", protect: parseRules(env.RAD_PROTECT), hostnames: parseHosts(env.RAD_HOSTNAMES),
    inject: String(env.RAD_INJECT) !== "false", debug: String(env.RAD_DEBUG) === "true", managed: false, rev: 0,
  };
}

// ------------------------------------------------------------------ settings from the dashboard

let heldSettings = null;   // { owner, at, ttl, data } for this isolate

async function settingsCacheKey(cfg) {
  const id = b64url(await crypto.subtle.digest("SHA-256", enc.encode(`${cfg.gateway}|${cfg.key}|${cfg.secret}`)));
  return new Request(`https://rad-edge.invalid/settings/${id}`);
}

async function fetchSettings(cfg, ctx) {
  const reply = await fetch(`${cfg.gateway}/v1/edge/config`, { headers: secretHeaders(cfg), signal: AbortSignal.timeout(CONFIG_TIMEOUT_MS) });
  // RAD-S1 no longer accepts this secret (removed in the dashboard, or rotated): the Worker switches itself off.
  const data = reply.status === 401 ? { managed: true, mode: "off", protect: [], ttl: 60 } : reply.ok ? await reply.json() : null;
  if (!data) throw new Error(`settings ${reply.status}`);
  const ttl = Math.min(Math.max(Number(data.ttl) || 30, 5), CONFIG_TTL_MAX_S);
  const kept = { managed: data.managed === true, mode: data.mode, protect: data.protect, hostnames: data.hostnames, inject: data.inject, rev: data.rev, ttl };
  const cache = globalThis.caches?.default;
  if (cache) ctx.waitUntil(cache.put(await settingsCacheKey(cfg), new Response(JSON.stringify(kept), { headers: { "cache-control": `max-age=${ttl}` } })).catch(() => {}));
  return kept;
}

function applySettings(cfg, data) {
  if (!data || !data.managed || !["off", "watch", "enforce"].includes(data.mode)) return cfg;
  return { ...cfg, managed: true, rev: Number.isInteger(data.rev) ? data.rev : 0, mode: cfg.mode === "off" ? "off" : data.mode,
           protect: parseRules(data.protect), hostnames: parseHosts(data.hostnames), inject: data.inject !== false };
}

// Held in the isolate, then the colo's cache, then fetched. An old copy is used while a new one is fetched,
// and if RAD-S1 can't be reached the last copy (or the Worker's own variables) stays in force.
export async function settings(cfg, ctx, now = Date.now()) {
  const owner = `${cfg.gateway}|${cfg.key}`;
  const mine = heldSettings && heldSettings.owner === owner ? heldSettings : null;
  if (mine && now - mine.at < mine.ttl * 1000) return applySettings(cfg, mine.data);
  const refresh = (async () => {
    const cache = globalThis.caches?.default;
    let data = null;
    if (cache && !mine) {
      const hit = await cache.match(await settingsCacheKey(cfg)).catch(() => null);
      if (hit) data = await hit.json().catch(() => null);
    }
    data ||= await fetchSettings(cfg, ctx);
    heldSettings = { owner, at: Date.now(), ttl: data.ttl || SETTINGS_BACKOFF_S, data };
    return data;
  })().catch(() => {
    // Keep what we had (or the Worker's own variables) and try again later, so a slow RAD-S1 costs one visitor
    // one short wait per isolate, not every request.
    heldSettings = mine ? { ...mine, at: Date.now(), ttl: 15 } : { owner, at: Date.now(), ttl: SETTINGS_BACKOFF_S, data: null };
    const cache = globalThis.caches?.default;
    if (cache && !mine) {   // tell the other isolates in this data centre too (an empty copy = use the Worker's own variables)
      ctx.waitUntil(settingsCacheKey(cfg).then((key) => cache.put(key, new Response("{}", { headers: { "cache-control": `max-age=${SETTINGS_BACKOFF_S}` } }))).catch(() => {}));
    }
    return mine ? mine.data : null;
  });
  if (mine) {
    ctx.waitUntil(refresh);
    return applySettings(cfg, mine.data);
  }
  return applySettings(cfg, await refresh);
}

export function resetSettingsForTests() { heldSettings = null; decideDownUntil.clear(); }

// Origins disagree on what a path means: some decode %63 to "c", ignore case (IIS), collapse "//",
// or drop ";params" (Java). Match rules against the most generous reading so no spelling of a
// protected path gets past. Over-matching only costs a check; under-matching is a bypass.
export function canonPath(path) {
  let p = String(path || "/");
  for (let i = 0; i < 3 && /%[0-9a-f]{2}/i.test(p); i++) {
    try { p = decodeURIComponent(p); } catch { p = p.replace(/%([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16))); }
  }
  p = p.replace(/\\/g, "/").replace(/;[^/]*/g, "").replace(/\/{2,}/g, "/").toLowerCase();
  const out = [];
  for (const seg of p.split("/")) {
    if (seg === "..") out.pop();
    else if (seg !== "." && seg !== "") out.push(seg);
  }
  return "/" + out.join("/");
}

export function isProtected(method, path, protect) {
  const m = method === "HEAD" ? "GET" : method;
  const c = canonPath(path);
  return protect.some((p) => {
    if (p.method && p.method !== m && p.method !== method) return false;
    if (p.path === "*") return true;
    if (p.path.endsWith("*")) {
      const prefix = canonPath(p.path.slice(0, -1)) ;
      const base = prefix === "/" ? "/" : prefix + (p.path.slice(0, -1).endsWith("/") ? "/" : "");
      return c.startsWith(base) || (base.endsWith("/") && c === base.slice(0, -1));
    }
    return c === canonPath(p.path);
  });
}

// ------------------------------------------------------------------ the pass and the page nonce

const keys = new Map();
function passKey(secret) {
  if (!keys.has(secret)) {
    keys.set(secret, (async () => {
      const root = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
      const derived = await crypto.subtle.sign("HMAC", root, enc.encode("rad-edge-pass-v1"));
      return crypto.subtle.importKey("raw", derived, { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
    })());
  }
  return keys.get(secret);
}

// A pass is good only from the network it was given to: the full IPv4 address, or the IPv6 /64.
export function ipScope(ip) {
  if (!ip) return "";
  if (!ip.includes(":")) return ip;
  const [head, tail = ""] = ip.split("::");
  const a = head ? head.split(":") : [], b = tail ? tail.split(":") : [];
  const full = ip.includes("::") ? [...a, ...Array(8 - a.length - b.length).fill("0"), ...b] : a;
  return full.slice(0, 4).map((g) => parseInt(g || "0", 16).toString(16)).join(":") + "::/64";
}

async function tag(key, label, value, size = 16) {
  return b64url(await crypto.subtle.sign("HMAC", key, enc.encode(`${label}:${value}`))).slice(0, size);
}

async function signed(key, kind, payload) {
  const body = b64url(enc.encode(JSON.stringify(payload)));
  return `${body}.${b64url(await crypto.subtle.sign("HMAC", key, enc.encode(`${kind}.${body}`)))}`;
}

async function opened(key, kind, value) {
  const [body, sig] = String(value).split(".");
  if (!body || !sig || !(await crypto.subtle.verify("HMAC", key, unb64url(sig), enc.encode(`${kind}.${body}`)))) return null;
  return JSON.parse(new TextDecoder().decode(unb64url(body)));
}

const cookie = (header, name) => (header || "").match(new RegExp(`(?:^|;\\s*)${name}=([A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+)`))?.[1];

export async function issuePass(secret, outcome, sid, ip, ua, now = Date.now()) {
  const key = await passKey(secret);
  return signed(key, "pass", { o: outcome, s: String(sid || "").slice(0, 64), e: Math.floor(now / 1000) + PASS_TTL_S[outcome],
                               i: await tag(key, "ip", ipScope(ip)), u: await tag(key, "ua", ua || "", 12) });
}

export async function readPass(secret, cookieHeader, ip, ua, now = Date.now()) {
  const value = cookie(cookieHeader, PASS);
  if (!value) return { state: "none" };
  try {
    const key = await passKey(secret);
    const p = await opened(key, "pass", value);
    if (!p) return { state: "invalid" };
    if (!(p.e > now / 1000)) return { state: "expired" };
    if (p.i !== (await tag(key, "ip", ipScope(ip))) || p.u !== (await tag(key, "ua", ua || "", 12))) return { state: "moved" };
    return HELD.has(p.o) ? { state: p.o, sid: p.s } : { state: "invalid" };
  } catch {
    return { state: "invalid" };
  }
}

// Set with every page this Worker serves. A batch earns a first pass only alongside it, so a
// pass needs a page loaded from this site, not just a request shaped like our script's.
export async function issueNonce(secret, ip, ua, now = Date.now()) {
  const key = await passKey(secret);
  return signed(key, "nonce", { e: Math.floor(now / 1000) + NONCE_TTL_S, i: await tag(key, "ip", ipScope(ip)), u: await tag(key, "ua", ua || "", 12) });
}

export async function readNonce(secret, cookieHeader, ip, ua, now = Date.now()) {
  const value = cookie(cookieHeader, NONCE);
  if (!value) return false;
  try {
    const key = await passKey(secret);
    const n = await opened(key, "nonce", value);
    return Boolean(n && n.e > now / 1000 && n.i === (await tag(key, "ip", ipScope(ip))) && n.u === (await tag(key, "ua", ua || "", 12)));
  } catch {
    return false;
  }
}

const passCookie = (value, outcome) => `${PASS}=${value}; Path=/; Max-Age=${PASS_TTL_S[outcome]}; Secure; HttpOnly; SameSite=Lax`;
const nonceCookie = (value) => `${NONCE}=${value}; Path=/; Max-Age=${NONCE_TTL_S}; Secure; HttpOnly; SameSite=Lax`;

// ------------------------------------------------------------------ talking to RAD-S1

const visitorIp = (request) => request.headers.get("cf-connecting-ip") || "";
const userAgent = (request) => request.headers.get("user-agent") || "";

function seenHeaders(request) {
  const out = {};
  for (const name of HEADERS) {
    const value = request.headers.get(name);
    if (value) out[name] = value;
  }
  return out;
}

const secretHeaders = (cfg) => ({ "content-type": "application/json", "x-agent-detection-key": cfg.key,
                                  "x-agent-detection-secret": cfg.secret, "x-rad-edge-version": VERSION, "x-rad-edge-rev": String(cfg.rev || 0) });

export function report(request, response, cfg, id, seen = {}) {
  // The full URL is only used to check a signature, then dropped, along with the address once it's hashed.
  const body = { requests: [{ id, method: request.method, url: request.url, headers: seenHeaders(request), document: isDocument(response),
                              ip: visitorIp(request) || undefined, ...seen }] };
  return fetch(`${cfg.gateway}/v1/page-requests`, { method: "POST", headers: secretHeaders(cfg), body: JSON.stringify(body) });
}

async function cacheKey(request) {
  const text = JSON.stringify([visitorIp(request), request.method, seenHeaders(request)]);
  const hash = b64url(await crypto.subtle.digest("SHA-256", enc.encode(text)));
  return new Request(`https://rad-edge.invalid/decide/${hash}`);
}

// What to do with a request on a protected path that has no pass. If RAD-S1 can't answer in time, the request goes
// through, and so do this isolate's next DECIDE_BACKOFF_S seconds of requests, without asking again.
const decideDownUntil = new Map();   // gateway -> time
const UNAVAILABLE = { action: "allow", reason: "gateway_unavailable" };
const downKey = (cfg) => new Request(`https://rad-edge.invalid/down/${encodeURIComponent(cfg.gateway)}`);
function gatewayDown(cfg, ctx) {
  decideDownUntil.set(cfg.gateway, Date.now() + DECIDE_BACKOFF_S * 1000);
  const cache = globalThis.caches?.default;   // and the other isolates in this data centre
  if (cache) ctx.waitUntil(cache.put(downKey(cfg), new Response("1", { headers: { "cache-control": `max-age=${DECIDE_BACKOFF_S}` } })).catch(() => {}));
  return UNAVAILABLE;
}

async function knownDown(cfg, cache) {
  if (Date.now() < (decideDownUntil.get(cfg.gateway) || 0)) return true;
  if (!cache) return false;
  const marked = await cache.match(downKey(cfg)).catch(() => null);
  if (marked) decideDownUntil.set(cfg.gateway, Date.now() + 2000);
  return Boolean(marked);
}

export async function decide(request, cfg, ctx) {
  const cache = globalThis.caches?.default;
  const signedRequest = request.headers.has("signature");   // signed requests carry a fresh nonce, so their answer can't be reused
  const key = cache && !signedRequest ? await cacheKey(request) : null;
  if (key) {
    const held = await cache.match(key).catch(() => null);
    if (held) return held.json();
  }
  if (await knownDown(cfg, cache)) return UNAVAILABLE;
  try {
    const reply = await fetch(`${cfg.gateway}/v1/edge/decide`, {
      method: "POST", headers: secretHeaders(cfg), signal: AbortSignal.timeout(DECIDE_TIMEOUT_MS),
      body: JSON.stringify({ method: request.method, url: request.url, headers: seenHeaders(request), ip: visitorIp(request) || undefined, document: true }),
    });
    if (!reply.ok) return gatewayDown(cfg, ctx);
    const answer = await reply.json();
    if (!["allow", "challenge", "block"].includes(answer?.action)) return gatewayDown(cfg, ctx);
    const decided = { action: answer.action, reason: safeReason(answer.reason) };
    const keep = Math.min(Number.isFinite(answer.cache_s) ? answer.cache_s : DECISION_CACHE_S, DECISION_CACHE_S);
    if (key && keep > 0) ctx.waitUntil(cache.put(key, new Response(JSON.stringify(decided), { headers: { "cache-control": `max-age=${keep}` } })).catch(() => {}));
    return decided;
  } catch {
    return gatewayDown(cfg, ctx);
  }
}

// ------------------------------------------------------------------ what a visitor sees

const wantsPage = (request) => (request.headers.get("accept") || "").includes("text/html") || request.headers.get("sec-fetch-dest") === "document";
const isNavigation = (request) => (request.method === "GET" || request.method === "HEAD") && wantsPage(request);
const isFormPost = (request) => request.method === "POST" && request.headers.get("sec-fetch-dest") === "document";

const NO_STORE = { "cache-control": "no-store", "x-robots-tag": "noindex" };
const PAGE_STYLE = "body{margin:0;min-height:100vh;display:grid;place-items:center;font:16px/1.5 system-ui,-apple-system,sans-serif;color:#18181b;background:#fafafa}main{max-width:420px;padding:32px;text-align:center}h1{font-size:20px;margin:16px 0 8px}p{margin:0;color:#52525b}small{display:block;margin-top:24px;color:#a1a1aa;font-size:12px}.s{width:28px;height:28px;margin:auto;border:3px solid #e4e4e7;border-top-color:#059669;border-radius:50%;animation:r .8s linear infinite}@keyframes r{to{transform:rotate(1turn)}}";

export function blocked(request, reason) {
  reason = safeReason(reason);
  const ray = (request.headers.get("cf-ray") || "").replace(/[^A-Za-z0-9-]/g, "").slice(0, 40);
  const headers = { ...NO_STORE, "x-rad-edge": `block; reason=${reason}` };
  if (!wantsPage(request)) {
    return new Response(JSON.stringify({ error: "automated_access_blocked", reason, ray }), { status: 403, headers: { ...headers, "content-type": "application/json" } });
  }
  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>Access blocked</title><style>${PAGE_STYLE}</style></head><body><main><h1>Automated access is blocked</h1><p>This page doesn't accept automated visitors. If you're a person, contact the site and quote the reference below.</p><small>Resemble Agent Detection · ${reason}${ray ? " · " + ray : ""}</small></main></body></html>`;
  return new Response(html, { status: 403, headers: { ...headers, "content-type": "text/html; charset=utf-8" } });
}

// A page that runs our script, waits for the pass, then loads the page that was asked for.
// A form post can't be replayed, so after a post the page goes back to where the form was.
export function challenge(cfg, reason, back = false) {
  reason = safeReason(reason);
  const next = back ? `location.replace(document.referrer&&new URL(document.referrer).origin===location.origin?document.referrer:"/")` : "location.reload()";
  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>One moment…</title><style>${PAGE_STYLE}</style></head><body><main><div class="s"></div><h1>One moment</h1><p id="m">Checking your browser before you continue.</p><noscript><p>Turn on JavaScript to continue.</p></noscript><small>Resemble Agent Detection</small></main>
<script async src="${BASE}/sdk.js" data-resemble-key="${cfg.key}" data-resemble-endpoint="${BASE}/v1/events"></script>
<script>(()=>{let n=0;const t=setInterval(async()=>{n++;try{const r=await fetch("${BASE}/pass",{cache:"no-store",credentials:"same-origin"});if(r.status===204){clearInterval(t);${next};return}}catch{}if(n>=50){clearInterval(t);document.getElementById("m").textContent="We couldn't check your browser. Reload the page to try again."}},300)})();</script></body></html>`;
  return new Response(html, { status: 403, headers: { ...NO_STORE, "content-type": "text/html; charset=utf-8", "x-rad-edge": `challenge; reason=${reason}` } });
}

// A page with a nonce-based Content Security Policy only runs scripts carrying its nonce, so our tag takes the page's.
export function cspNonce(response) {
  const policy = response.headers.get("content-security-policy") || "";
  const directives = policy.split(";").map((d) => d.trim().split(/\s+/));
  for (const name of ["script-src-elem", "script-src", "default-src"]) {
    const found = directives.find((parts) => (parts[0] || "").toLowerCase() === name);
    if (found) return found.map((source) => /^'nonce-([A-Za-z0-9+/_=-]{8,200})'$/.exec(source)?.[1]).find(Boolean) || "";
  }
  return "";
}

// We add cookies to pages, so a page a shared cache could keep becomes private to the browser.
export function keepPrivate(headers) {
  const policy = (headers.get("cache-control") || "").split(",").map((d) => d.trim()).filter(Boolean);
  if (!policy.length) return;
  const kept = policy.filter((d) => !/^(public|s-maxage=.*|proxy-revalidate)$/i.test(d) && !/^private$/i.test(d));
  if (!kept.some((d) => /^no-store$/i.test(d))) kept.unshift("private");
  headers.set("cache-control", kept.join(", "));
}

function withoutOwnCookies(request) {
  const raw = request.headers.get("cookie");
  if (!raw) return request;
  const kept = raw.split(";").map((c) => c.trim()).filter((c) => c && !OWN_COOKIES.has(c.split("=")[0]));
  if (kept.length === raw.split(";").filter((c) => c.trim()).length) return request;
  const headers = new Headers(request.headers);
  if (kept.length) headers.set("cookie", kept.join("; "));
  else headers.delete("cookie");
  return new Request(request, { headers });
}

function injectTag(response, cfg) {
  let found = false;
  const nonce = cspNonce(response);
  const tagHtml = `<script async src="${BASE}/sdk.js" data-resemble-key="${cfg.key}" data-resemble-endpoint="${BASE}/v1/events"${nonce ? ` nonce="${nonce}"` : ""}></script>`;
  const point = (el) => {
    found = true;
    el.setAttribute("src", `${BASE}/sdk.js`);
    el.setAttribute("data-resemble-key", cfg.key);
    el.setAttribute("data-resemble-endpoint", `${BASE}/v1/events`);
    for (const old of ["data-porter-key", "data-porter-endpoint", "integrity", "crossorigin"]) el.removeAttribute(old);
  };
  return new HTMLRewriter()
    .on("script[data-resemble-key]", { element: point })
    .on("script[data-porter-key]", { element: point })
    .on("head", { element(el) { el.onEndTag((end) => { if (!found) { found = true; end.before(tagHtml, { html: true }); } }); } })
    .onDocument({ end(end) { if (!found) { found = true; end.append(tagHtml, { html: true }); } } })   // a page with no <head>
    .transform(response);
}

// ------------------------------------------------------------------ routes under /__rad

// Only a good copy is cached. If RAD-S1 can't serve it, the page just runs without our script.
async function serveScript(cfg) {
  try {
    const reply = await fetch(`${cfg.gateway}/sdk/agent-detection.js`, {
      cf: { cacheEverything: true, cacheTtlByStatus: { "200-299": 300, "300-599": 0 } }, signal: AbortSignal.timeout(SCRIPT_TIMEOUT_MS),
    });
    if (reply.ok) {
      const code = await reply.text();
      return new Response(code, { headers: { "content-type": "text/javascript; charset=utf-8", "cache-control": "public, max-age=300" } });
    }
  } catch {}
  return new Response("/* Resemble Agent Detection is unavailable right now. */", { status: 503, headers: { "content-type": "text/javascript; charset=utf-8", "cache-control": "no-store" } });
}

// Our script's batches go to RAD-S1 from here, with the visitor's address, and come back with a fresh pass.
// A first pass needs the nonce from a page this Worker served and a fingerprint RAD-S1 has accepted;
// after that, each batch renews the pass it holds.
async function relayBatch(request, cfg) {
  const declared = Number(request.headers.get("content-length") || 0);
  if (declared > MAX_BATCH_BYTES) return new Response(null, { status: 413 });
  const body = await request.arrayBuffer();
  if (body.byteLength > MAX_BATCH_BYTES) return new Response(null, { status: 413 });
  const url = new URL(request.url), ip = visitorIp(request), ua = userAgent(request), cookies = request.headers.get("cookie");
  const held = await readPass(cfg.secret, cookies, ip, ua);
  const earned = HELD.has(held.state) || await readNonce(cfg.secret, cookies, ip, ua);
  const headers = new Headers();
  for (const name of [...HEADERS, "content-type", "origin"]) {
    const value = request.headers.get(name);
    if (value) headers.set(name, value);
  }
  if (!headers.get("origin")) headers.set("origin", url.origin);
  for (const [name, value] of Object.entries(secretHeaders(cfg))) if (name !== "content-type") headers.set(name, value);
  headers.set("x-rad-visitor-ip", ip);
  if (!earned) headers.set("x-rad-edge-unproven", "1");
  const upstream = await fetch(`${cfg.gateway}/v1/edge/events${url.search}`, { method: "POST", headers, body, signal: AbortSignal.timeout(RELAY_TIMEOUT_MS) });
  const text = await upstream.text();
  const out = new Headers({ "content-type": upstream.headers.get("content-type") || "application/json", "cache-control": "no-store" });
  if (upstream.ok && earned) {
    try {
      const answer = JSON.parse(text);
      // A first pass also needs RAD-S1 to hold the visit's browser fingerprint, which our script sends straight away.
      if (answer.session_id && (HELD.has(held.state) || answer.need_env === false)) {
        const outcome = OUTCOMES.has(answer.settled) ? answer.settled : "pending";
        out.append("set-cookie", passCookie(await issuePass(cfg.secret, outcome, answer.session_id, ip, ua), outcome));
      }
    } catch {}
  }
  return new Response(text, { status: upstream.status, headers: out });
}

// Lets Resemble check that this Worker, holding this site's secret, answers on this hostname. Only someone who
// knows the secret can produce or check the proof, and it says nothing else about the site.
async function health(request, cfg) {
  const url = new URL(request.url);
  const challengeText = url.searchParams.get("c") || "";
  const body = { version: VERSION };
  if (/^[a-f0-9]{32,128}$/.test(challengeText)) {
    const key = await crypto.subtle.importKey("raw", enc.encode(cfg.secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const proof = await crypto.subtle.sign("HMAC", key, enc.encode(`rad-edge-health-v1.${url.hostname}.${challengeText}`));
    Object.assign(body, { host: url.hostname, mode: cfg.mode, rev: cfg.rev || 0, managed: cfg.managed, proof: b64url(proof) });
  }
  return new Response(JSON.stringify(body), { headers: { "content-type": "application/json", ...NO_STORE } });
}

async function routeOwn(request, cfg, path) {
  if (path === `${BASE}/health` && request.method === "GET") return health(request, cfg);
  if (path === `${BASE}/sdk.js` && request.method === "GET") return serveScript(cfg);
  if (path === `${BASE}/v1/events` && request.method === "POST") return relayBatch(request, cfg);
  if (path === `${BASE}/pass` && request.method === "GET") {
    const held = await readPass(cfg.secret, request.headers.get("cookie"), visitorIp(request), userAgent(request));
    return new Response(null, { status: HELD.has(held.state) ? 204 : 401, headers: { "cache-control": "no-store" } });
  }
  return new Response("Not found", { status: 404 });
}

// ------------------------------------------------------------------ every other request

async function withNonce(response, cfg, request) {
  const out = new Response(response.body, response);
  out.headers.append("set-cookie", nonceCookie(await issueNonce(cfg.secret, visitorIp(request), userAgent(request))));
  return out;
}

export async function handle(request, env, ctx, origin = fetch) {
  let cfg, url;
  try {
    cfg = config(env);
    url = new URL(request.url);
  } catch {
    return origin(request);
  }
  if (cfg.mode === "off") return origin(request);
  try { cfg = await settings(cfg, ctx); } catch {}
  if (cfg.hostnames.length && !cfg.hostnames.includes(url.hostname.toLowerCase())) return origin(request);
  if (url.pathname.startsWith(`${BASE}/`) && (cfg.mode !== "off" || url.pathname === `${BASE}/health`)) {
    try { return await routeOwn(request, cfg, url.pathname); } catch { return new Response("Unavailable", { status: 503 }); }
  }
  if (cfg.mode === "off") return origin(withoutOwnCookies(request));   // switched off in the dashboard

  let pass = { state: "none" }, guarded = false, decided = null;
  try {
    pass = await readPass(cfg.secret, request.headers.get("cookie"), visitorIp(request), userAgent(request));
    guarded = isProtected(request.method, url.pathname, cfg.protect);
    if (guarded && cfg.mode === "enforce") {
      // What was stopped is reported too, after the answer, so the dashboard can show it.
      const stop = (answer, action, reason) => {
        ctx.waitUntil(report(request, answer, cfg, crypto.randomUUID().replaceAll("-", ""), { pass: pass.state, protected: true, enforced: `${action}:${safeReason(reason)}` }).catch(() => {}));
        return answer;
      };
      if (pass.state === "agent") return stop(blocked(request, "rad_verdict"), "block", "rad_verdict");
      if (!HELD.has(pass.state)) {
        decided = await decide(request, cfg, ctx);
        if (decided.action === "block") return stop(blocked(request, decided.reason), "block", decided.reason);
        if (decided.action === "challenge") {
          if (isNavigation(request) || isFormPost(request)) {
            return stop(await withNonce(challenge(cfg, decided.reason, isFormPost(request)), cfg, request), "challenge", decided.reason);
          }
          return stop(blocked(request, decided.reason), "block", decided.reason);
        }
      }
    }
  } catch {}

  const response = await origin(withoutOwnCookies(request));
  if (request.headers.get("upgrade")) return response;   // websockets and the like pass straight through
  try {
    const reading = request.method === "GET" || request.method === "HEAD";
    const doc = isDocument(response);
    // In watch mode a protected request is reported whatever its method or type, so the dashboard
    // shows what enforcing would stop on form posts and API calls too. Enforce mode reports its own stops above.
    if (guarded && cfg.mode === "watch" && !(reading && doc)) {
      ctx.waitUntil(report(request, response, cfg, crypto.randomUUID().replaceAll("-", ""), { pass: pass.state, protected: true }).catch(() => {}));
      return response;
    }
    if (!reading || !(doc || AGENT_PATHS.has(url.pathname))) return response;
    // A visitor already holding a pass is known to RAD-S1 through its batches. Its ordinary pages
    // aren't reported, which keeps calls to RAD-S1 to the requests that tell it something.
    const telling = !HELD.has(pass.state) || guarded || request.headers.has("signature-agent") || AGENT_PATHS.has(url.pathname);
    let id = null;
    if (telling) {
      id = crypto.randomUUID().replaceAll("-", "");
      ctx.waitUntil(report(request, response, cfg, id, { pass: pass.state, protected: guarded }).catch(() => {}));
    }
    if (!doc) return response;
    let answer = new Response(response.body, response);
    // Our script reads this once and clears it. It's a random id with no other meaning.
    if (id) answer.headers.append("set-cookie", `rad_pr=${id}; Path=/; Max-Age=${REQUEST_COOKIE_S}; SameSite=Lax; Secure`);
    if (!HELD.has(pass.state)) answer.headers.append("set-cookie", nonceCookie(await issueNonce(cfg.secret, visitorIp(request), userAgent(request))));
    if (id || !HELD.has(pass.state)) keepPrivate(answer.headers);
    if (cfg.debug) answer.headers.set("x-rad-edge", `pass=${pass.state}; protected=${guarded}${decided ? `; decided=${decided.action}:${decided.reason}` : ""}; mode=${cfg.mode}; rev=${cfg.rev}; v=${VERSION}`);
    if (cfg.inject && typeof HTMLRewriter !== "undefined") answer = injectTag(answer, cfg);
    return answer;
  } catch {
    return response;
  }
}

// Last line of defence: if anything in this Worker throws, Cloudflare sends the request to the site as if the Worker
// weren't there, instead of showing its own error page.
export default {
  fetch(request, env, ctx) {
    ctx.passThroughOnException?.();
    return handle(request, env, ctx);
  },
};
